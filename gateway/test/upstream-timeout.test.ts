import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AddressInfo } from 'node:net';
import type { CompletionBackend } from '../src/backend.js';
import { mockDeployment } from '../src/deployment.js';
import { upstreamBackend } from '../src/upstream.js';
import {
  DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS,
  DEFAULT_UPSTREAM_FIRST_BYTE_TIMEOUT_MS,
  DEFAULT_UPSTREAM_IDLE_TIMEOUT_MS,
} from '../src/server.js';
import { generated, harness, type Harness, type HarnessInput } from './helpers.js';
import { pickAddressablePort } from './support/served-gateway.js';

afterEach(() => vi.unstubAllEnvs());

const TARGET = '/v1/chat/completions';
const BODY = '{"model":"mock-model-1","messages":[{"role":"user","content":"hello"}]}';
const STREAM_BODY = '{"model":"mock-model-1","messages":[{"role":"user","content":"hello"}],"stream":true}';
const EARLY = 'data: {"id":"chatcmpl-timeout","object":"chat.completion.chunk","created":1780000000,"model":"mock-model-1","choices":[{"index":0,"delta":{"content":"early"},"finish_reason":null}]}\n\n';
const CREDENTIAL = 'upstream-timeout';

function options(timeouts: { connect?: number; firstByte?: number; idle?: number }): HarnessInput['gateway'] {
  return {
    upstreamConnectTimeoutMs: timeouts.connect,
    upstreamFirstByteTimeoutMs: timeouts.firstByte,
    upstreamIdleTimeoutMs: timeouts.idle,
  } as HarnessInput['gateway'];
}

interface Stalled {
  readonly backend: CompletionBackend;
  readonly signal: () => AbortSignal | undefined;
  readonly released: () => boolean;
}

function stalled(stage: 'connect' | 'first-byte' | 'idle', streaming: boolean): Stalled {
  let signal: AbortSignal | undefined;
  let released = false;
  const backend: CompletionBackend = {
    async respond(_raw, _request, cancel) {
      signal = cancel;
      if (stage === 'connect') {
        return await new Promise((_resolve, reject) => {
          cancel.addEventListener('abort', () => {
            released = true;
            reject(new Error('upstream aborted'));
          }, { once: true });
        });
      }
      return {
        status: 200,
        contentType: streaming ? 'text/event-stream' : 'application/json',
        chunks: (async function* () {
          try {
            if (stage === 'idle') yield Buffer.from(EARLY);
            await new Promise<void>((_resolve, reject) => {
              if (cancel.aborted) {
                reject(new Error('upstream aborted'));
                return;
              }
              cancel.addEventListener('abort', () => {
                reject(new Error('upstream aborted'));
              }, { once: true });
            });
          } finally {
            released = true;
          }
        })(),
        usage: Promise.resolve({ model: 'mock-model-1', promptTokens: 1, completionTokens: 1 }),
      };
    },
  };
  return { backend, signal: () => signal, released: () => released };
}

async function serving(stall: Stalled, timeouts: { connect?: number; firstByte?: number; idle?: number }): Promise<Harness> {
  return await harness({
    credentials: [generated(CREDENTIAL, ['complete', 'read'])],
    gateway: {
      deployment: mockDeployment({ model: 'mock-model-1' }),
      backend: stall.backend,
      ...options(timeouts),
    },
  });
}

async function completion(h: Harness, body: string) {
  return await h.inject({
    method: 'POST',
    url: TARGET,
    headers: h.signFor(CREDENTIAL, 'POST', TARGET, body),
    payload: body,
  });
}

async function listen(h: Harness): Promise<string> {
  await h.app.listen({ port: await pickAddressablePort(), host: '127.0.0.1' });
  return `http://127.0.0.1:${String((h.app.server.address() as AddressInfo).port)}`;
}

async function streamed(h: Harness, base: string): Promise<Response> {
  return await fetch(`${base}${TARGET}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...h.signFor(CREDENTIAL, 'POST', TARGET, STREAM_BODY) },
    body: STREAM_BODY,
  });
}

async function lineFor(h: Harness) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const line = h.log.entries().find((entry) => entry.p === TARGET);
    if (line !== undefined) return line;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error('no access line reached the log');
}

describe('upstream timeout refusals', () => {
  it('ships the same 120-second default for all three bounds', () => {
    expect([
      DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS,
      DEFAULT_UPSTREAM_FIRST_BYTE_TIMEOUT_MS,
      DEFAULT_UPSTREAM_IDLE_TIMEOUT_MS,
    ]).toEqual([120_000, 120_000, 120_000]);
  });

  it('reads the connect bound from the environment when no option states one', async () => {
    vi.stubEnv('ASHAVERI_UPSTREAM_CONNECT_TIMEOUT_MS', '25');
    const stall = stalled('connect', false);
    const h = await harness({
      credentials: [generated(CREDENTIAL, ['complete', 'read'])],
      gateway: { deployment: mockDeployment({ model: 'mock-model-1' }), backend: stall.backend },
    });
    try {
      const answer = await completion(h, BODY);
      expect(answer.statusCode).toBe(504);
      expect(answer.json.error).toMatchObject({ code: 'UPSTREAM_TIMEOUT', bound: 'connect' });
    } finally {
      await h.app.close();
    }
  });

  it('refuses an upstream timeout that is not a positive whole number the timer can hold', async () => {
    await expect(harness({ gateway: options({ connect: 0 }) })).rejects.toThrow(/upstreamConnectTimeoutMs/u);
    await expect(harness({ gateway: options({ idle: 2_147_483_648 }) })).rejects.toThrow(/upstreamIdleTimeoutMs/u);
    vi.stubEnv('ASHAVERI_UPSTREAM_IDLE_TIMEOUT_MS', '0');
    await expect(harness()).rejects.toThrow(/ASHAVERI_UPSTREAM_IDLE_TIMEOUT_MS/u);
    vi.stubEnv('ASHAVERI_UPSTREAM_IDLE_TIMEOUT_MS', '2147483648');
    await expect(harness()).rejects.toThrow(/ASHAVERI_UPSTREAM_IDLE_TIMEOUT_MS/u);
  });

  it('does not let empty chunks satisfy the first-byte bound or re-arm idle', async () => {
    let signal: AbortSignal | undefined;
    const backend: CompletionBackend = {
      async respond(_raw, _request, cancel) {
        signal = cancel;
        return {
          status: 200,
          contentType: 'text/event-stream',
          chunks: (async function* () {
            for (;;) {
              yield new Uint8Array(0);
              await new Promise<void>((_resolve, reject) => {
                if (cancel.aborted) {
                  reject(new Error('upstream aborted'));
                  return;
                }
                cancel.addEventListener('abort', () => reject(new Error('upstream aborted')), { once: true });
              });
            }
          })(),
          usage: Promise.resolve({ model: 'mock-model-1', promptTokens: 1, completionTokens: 1 }),
        };
      },
    };
    const h = await harness({
      credentials: [generated(CREDENTIAL, ['complete', 'read'])],
      gateway: {
        deployment: mockDeployment({ model: 'mock-model-1' }),
        backend,
        upstreamFirstByteTimeoutMs: 25,
        upstreamIdleTimeoutMs: 25,
      },
    });
    const base = await listen(h);
    try {
      const response = await streamed(h, base);
      expect(response.status).toBe(504);
      expect(await response.json()).toMatchObject({ error: { code: 'UPSTREAM_TIMEOUT', bound: 'first-byte' } });
      expect(signal?.aborted).toBe(true);
    } finally {
      await h.app.close();
    }
  });

  it('enforces the first-byte deadline when empty chunks resolve immediately', async () => {
    const backend: CompletionBackend = {
      async respond() {
        return {
          status: 200,
          contentType: 'text/event-stream',
          chunks: (async function* () {
            for (let at = 0; at < 200_000; at += 1) yield new Uint8Array(0);
          })(),
          usage: Promise.resolve({ model: 'mock-model-1', promptTokens: 1, completionTokens: 1 }),
        };
      },
    };
    const h = await harness({
      credentials: [generated(CREDENTIAL, ['complete', 'read'])],
      gateway: {
        deployment: mockDeployment({ model: 'mock-model-1' }),
        backend,
        upstreamFirstByteTimeoutMs: 1,
        upstreamIdleTimeoutMs: 25,
      },
    });
    const base = await listen(h);
    try {
      const response = await streamed(h, base);
      expect(response.status).toBe(504);
      expect(await response.json()).toMatchObject({ error: { code: 'UPSTREAM_TIMEOUT', bound: 'first-byte' } });
    } finally {
      await h.app.close();
    }
  });

  it('handles a usage rejection when a first-byte timeout ends the request', async () => {
    let signal: AbortSignal | undefined;
    const backend: CompletionBackend = {
      async respond(_raw, _request, cancel) {
        signal = cancel;
        return {
          status: 200,
          contentType: 'text/event-stream',
          chunks: (async function* () {
            await new Promise<void>((_resolve, reject) => {
              if (cancel.aborted) {
                reject(new Error('upstream aborted'));
                return;
              }
              cancel.addEventListener('abort', () => reject(new Error('upstream aborted')), { once: true });
            });
          })(),
          usage: new Promise((_resolve, reject) => {
            if (cancel.aborted) {
              reject(new Error('usage aborted'));
              return;
            }
            cancel.addEventListener('abort', () => reject(new Error('usage aborted')), { once: true });
          }),
        };
      },
    };
    const h = await serving({ backend, signal: () => signal, released: () => false }, { firstByte: 25 });
    try {
      const answer = await completion(h, STREAM_BODY);
      expect(answer.statusCode).toBe(504);
      expect(answer.json.error).toMatchObject({ code: 'UPSTREAM_TIMEOUT', bound: 'first-byte' });
      await new Promise((resolve) => setTimeout(resolve, 20));
    } finally {
      await h.app.close();
    }
  });

  it.each(['first-byte', 'idle'] as const)('names the %s bound while collecting a non-OK upstream body', async (stage) => {
    let signal: AbortSignal | undefined;
    const backend = upstreamBackend({
      baseUrl: 'http://upstream.test/v1',
      fetchImpl: async (_input, init) => {
        signal = init?.signal ?? undefined;
        return new Response(new ReadableStream<Uint8Array>({
          start(controller) {
            if (stage === 'idle') controller.enqueue(new TextEncoder().encode('partial failure'));
          },
        }), { status: 502, headers: { 'content-type': 'text/plain' } });
      },
    });
    const h = await harness({
      credentials: [generated(CREDENTIAL, ['complete', 'read'])],
      gateway: {
        deployment: mockDeployment({ model: 'mock-model-1' }),
        backend,
        upstreamConnectTimeoutMs: 25,
        upstreamFirstByteTimeoutMs: 25,
        upstreamIdleTimeoutMs: 25,
      },
    });
    try {
      const answer = await completion(h, BODY);
      expect(answer.statusCode).toBe(504);
      expect(answer.json.error).toMatchObject({ code: 'UPSTREAM_TIMEOUT', bound: stage });
      expect(signal?.aborted, 'the stalled upstream request is aborted').toBe(true);
      expect(await lineFor(h)).toMatchObject({ st: 504, deny: 'UPSTREAM_TIMEOUT', end: 'served' });
    } finally {
      await h.app.close();
    }
  });

  it('names the connect bound when the upstream never answers', async () => {
    const stall = stalled('connect', false);
    const h = await serving(stall, { connect: 25 });
    try {
      const answer = await completion(h, BODY);
      expect(answer.statusCode).toBe(504);
      expect(answer.json.error).toMatchObject({ code: 'UPSTREAM_TIMEOUT', bound: 'connect' });
      expect(stall.signal()?.aborted).toBe(true);
      expect(stall.released()).toBe(true);
      expect(await lineFor(h)).toMatchObject({ st: 504, deny: 'UPSTREAM_TIMEOUT', end: 'served' });
    } finally {
      await h.app.close();
    }
  });

  it('names the first-byte bound when a stream sends no bytes', async () => {
    const stall = stalled('first-byte', true);
    const h = await serving(stall, { firstByte: 25 });
    try {
      const answer = await completion(h, STREAM_BODY);
      expect(answer.statusCode).toBe(504);
      expect(answer.json.error).toMatchObject({ code: 'UPSTREAM_TIMEOUT', bound: 'first-byte' });
      expect(stall.signal()?.aborted).toBe(true);
      expect(stall.released()).toBe(true);
      expect(await lineFor(h)).toMatchObject({ st: 504, deny: 'UPSTREAM_TIMEOUT', end: 'served' });
    } finally {
      await h.app.close();
    }
  });

  it.each(['first-byte', 'idle'] as const)('names the %s bound while collecting a buffered body', async (bound) => {
    const stall = stalled(bound, false);
    const h = await serving(stall, { firstByte: 25, idle: 25 });
    try {
      const answer = await completion(h, BODY);
      expect(answer.statusCode).toBe(504);
      expect(answer.json.error).toMatchObject({ code: 'UPSTREAM_TIMEOUT', bound });
      expect(stall.released()).toBe(true);
      expect(await lineFor(h)).toMatchObject({ st: 504, deny: 'UPSTREAM_TIMEOUT', end: 'served' });
    } finally {
      await h.app.close();
    }
  });

  it('names the idle bound in the terminal event of an already-started stream', async () => {
    const stall = stalled('idle', true);
    const h = await serving(stall, { firstByte: 25, idle: 25 });
    const base = await listen(h);
    try {
      const response = await streamed(h, base);
      expect(response.status).toBe(200);
      const text = await response.text();
      expect(text).toContain(EARLY);
      const terminal = text.slice(text.indexOf(EARLY) + EARLY.length);
      expect(terminal).toContain('"code":"UPSTREAM_TIMEOUT"');
      expect(terminal).toContain('"bound":"idle"');
      expect(stall.signal()?.aborted).toBe(true);
      expect(stall.released()).toBe(true);
      expect(await lineFor(h)).toMatchObject({ st: 200, deny: 'UPSTREAM_TIMEOUT', end: 'destroyed' });
    } finally {
      await h.app.close();
    }
  });
});
