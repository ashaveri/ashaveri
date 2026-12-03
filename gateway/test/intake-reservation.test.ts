import { afterEach, describe, expect, it } from 'vitest';
import net from 'node:net';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { CompletionBackend } from '../src/backend.js';
import { mockBackend } from '../src/backend.js';
import { openMemoryAccessLog, type AccessLog } from '../src/aclog.js';
import { intakeGuardRefusal, type ReceiptIntakeGuard } from '../src/server.js';
import {
  durabilityForTesting,
  failNextSyncForTesting,
  openFileReceiptStore,
  openMemoryReceiptStore,
  type ReceiptRetention,
  type ReceiptStore,
  type RetainedWindow,
} from '../src/store.js';
import { fixedClock, generated, harness, type Harness } from './helpers.js';

/**
 * The capacity a completion claims for the time it is in flight, and the figures the intake guard
 * weighs that claim against.
 *
 * The guard reads the store's retained set and asks how many receipts the configured period takes at
 * the rate that set's own stamps measure. Two completions admitted in the same breath are each judged
 * against a count neither has yet increased, so both pass a bound that holds room for one, and the
 * second put retires a receipt the period still covers. The defect is therefore about the moment of
 * the decision, and every cell below constructs that moment rather than waiting for it: a claim is
 * held open by an upstream that will not answer, or by two `window()` reads released together, and
 * the assertions name the interleaving they prove.
 *
 * The second family is the release. A claim that is not given back is worse than the over-admission
 * this fixes: the process drifts toward refusing everything while its traffic looks merely heavy. So
 * each terminal outcome a completion can end on has its own cell, and each reads the process's own
 * integer after the request is over rather than inferring the release from whether some later request
 * happened to be served.
 */

const BOUND = 3;
/** A period no fixture receipt ever ages out of, so only the count and the rate decide. */
const TEN_YEARS_SECONDS = 10 * 365 * 24 * 60 * 60;
/** One instant for every stamp, so a retained set spans no seconds and measures the fastest traffic. */
const STAMP = 1_780_000_000;
const CREDENTIAL = 'reservation';
const TARGET = '/v1/chat/completions';
const BODY = '{"model":"mock-model-1","messages":[{"role":"user","content":"hello"}]}';

const retention: ReceiptRetention = {
  maxAgeSeconds: TEN_YEARS_SECONDS,
  maxCount: BOUND,
  time: fixedClock(() => STAMP + 60),
};
/** The guard a deployment that configures nothing but the two bounds runs: it reads from the bound. */
const atTheBound: ReceiptIntakeGuard = { retention };

/** A retained set of `count` receipts, all stamped at `STAMP`, as the store would report it. */
function held(count: number): RetainedWindow {
  return count === 0 ? { from: 0, to: 0, count: 0 } : { from: STAMP, to: STAMP, count };
}

interface Deferred {
  readonly promise: Promise<void>;
  resolve: () => void;
}

function deferred(): Deferred {
  let resolve: () => void = () => undefined;
  const promise = new Promise<void>((done) => {
    resolve = done;
  });
  return { promise, resolve: () => resolve() };
}

/**
 * A store whose `window()` reads are a barrier. Every admission decision in the case arrives here and
 * waits, so releasing them together makes "both were deciding against the same retained set" a fact
 * about the run rather than a hope about the event loop.
 */
function windowBarrier(inner: ReceiptStore, onArrival: () => void, gate: Deferred): ReceiptStore {
  return {
    ...inner,
    async window() {
      onArrival();
      await gate.promise;
      return inner.window();
    },
  };
}

interface Parked {
  readonly backend: CompletionBackend;
  calls(): number;
  releaseAll(): void;
}

/** An upstream that holds every completion it is given until the case lets it answer. */
function parkedBackend(): Parked {
  const inner = mockBackend();
  const waiting: Deferred[] = [];
  let calls = 0;
  return {
    calls: () => calls,
    releaseAll: () => {
      while (waiting.length > 0) waiting.shift()?.resolve();
    },
    backend: {
      async respond(raw, request, cancel) {
        calls += 1;
        const parked = deferred();
        waiting.push(parked);
        await parked.promise;
        return inner.respond(raw, request, cancel);
      },
    },
  };
}

/** A completion, and the three things a caller can observe about it. */
interface Answer {
  statusCode: number;
  code: string;
  message: string;
  receiptId: string | null;
}

/**
 * An access-log writer that has not taken the line yet. A deployer chooses this writer and its speed, and
 * a line it is still holding is an answer the gateway has not finished delivering, which is the interval
 * the capacity claim has to be handed back inside rather than at the end of. Everything but `record`
 * stays the ordinary memory writer's, so the lines are readable once the case lets them through.
 */
function slowLog() {
  const memory = openMemoryAccessLog();
  const release = deferred();
  const state = { handedOver: false };
  const log: AccessLog = {
    ...memory,
    async record(entry) {
      state.handedOver = true;
      await release.promise;
      await memory.record(entry);
    },
  };
  return { log, state, release };
}

/** An upstream that answers as soon as it is asked, and counts the asking. */
function answering(): Parked {
  const inner = mockBackend();
  let calls = 0;
  return {
    calls: () => calls,
    releaseAll: () => undefined,
    backend: {
      async respond(raw, request, cancel) {
        calls += 1;
        return inner.respond(raw, request, cancel);
      },
    },
  };
}

interface Serving {
  readonly h: Harness;
  readonly store: ReceiptStore;
  readonly upstream: Parked;
  /** What this process counts as claimed by completions it has admitted and not yet answered. */
  reservations(): number;
  complete(text: string): Promise<Answer>;
  /** Wait for a condition the event loop owes the case, and name it when it never arrives. */
  settle(what: () => boolean, why: string): Promise<void>;
  close(): Promise<void>;
}

async function serving(
  guard: ReceiptIntakeGuard,
  options: { store?: ReceiptStore; upstream?: Parked; perMinute?: number; accessLog?: AccessLog } = {},
): Promise<Serving> {
  const upstream = options.upstream ?? answering();
  const store = options.store ?? openMemoryReceiptStore({ retention });
  const h = await harness({
    credentials: [generated(CREDENTIAL, ['complete', 'read'])],
    ...(options.accessLog === undefined ? {} : { accessLog: options.accessLog }),
    gateway: {
      time: fixedClock(() => STAMP),
      backend: upstream.backend,
      store,
      receiptIntakeGuard: guard,
      ...(options.perMinute === undefined
        ? {}
        : { completionBound: { rate: { perMinute: options.perMinute, burst: options.perMinute } } }),
    },
  });
  return {
    h,
    store,
    upstream,
    reservations: () => h.app.intakeReservations(),
    async complete(text: string) {
      const body = BODY.replace('hello', text);
      const response = await h.app.inject({
        method: 'POST',
        url: TARGET,
        headers: { 'content-type': 'application/json', ...h.signFor(CREDENTIAL, 'POST', TARGET, body) },
        payload: body,
      });
      const parsed = response.payload.length === 0 ? {} : (JSON.parse(response.payload) as Record<string, unknown>);
      const error = (parsed.error ?? {}) as { message?: string; code?: string };
      const header = response.headers['x-ashaveri-receipt-id'];
      return {
        statusCode: response.statusCode,
        code: String(error.code ?? ''),
        message: String(error.message ?? ''),
        receiptId: typeof header === 'string' ? header : null,
      };
    },
    async settle(what: () => boolean, why: string) {
      for (let attempt = 0; attempt < 500 && !what(); attempt += 1) {
        await new Promise((resolve) => setTimeout(resolve, 2));
      }
      if (!what()) throw new Error(`never saw: ${why}`);
    },
    close: async () => {
      upstream.releaseAll();
      await h.app.close();
    },
  };
}

/** Files `count` receipts straight into a store, so a cell starts at a known retained set. */
async function fill(store: ReceiptStore, count: number): Promise<void> {
  for (let index = 0; index < count; index += 1) {
    await store.put(`rcpt_prefill_${String(index)}`, Uint8Array.from([index, 1, 2, 3]), STAMP);
  }
}

/** The receipts this store reports as held, at the instant asked. */
async function retained(store: ReceiptStore): Promise<RetainedWindow> {
  return store.window();
}

describe('the reservation as arithmetic', () => {
  it('refuses where the retained set beside the claims reaches the threshold', () => {
    // Two of three is below the point the guard starts reading, so nothing is refused. Add one claim
    // and the same store has reached it: the receipt that completion will file is one the bound has
    // to hold, and the period beside it takes more of them than the bound does.
    expect(intakeGuardRefusal(atTheBound, held(2))).toBeNull();
    expect(intakeGuardRefusal(atTheBound, held(2), 0, 1)).toMatchObject({
      retained: 2,
      reserved: 1,
      refusesAt: 3,
      bound: 3,
    });
    // The count the period is weighed against includes what is in flight, because a receipt promised is
    // a receipt the bound has to hold. What stays the store's own is the span those counts are measured
    // over: three receipts counted across a one-second span make two a second and take 2 * period + 1,
    // six make five a second and take 5 * period + 1, and both are worked from the two stamps the file
    // holds rather than from an instant a claim names.
    expect(intakeGuardRefusal(atTheBound, held(2), 0, 1)?.needed).toBe(2 * TEN_YEARS_SECONDS + 1);
    expect(intakeGuardRefusal(atTheBound, held(2), 0, 4)?.needed).toBe(5 * TEN_YEARS_SECONDS + 1);
    // The stamps the span is read from are the retained set's, claimed completions and all: a refusal
    // that moved them would be quoting an instant nobody had recorded.
    expect(intakeGuardRefusal(atTheBound, held(2), 0, 4)).toMatchObject({
      spanSeconds: 0,
      spanSupportSeconds: 1,
      source: 'fixture clock',
    });
  });

  it('weighs a claim against the threshold and leaves the retained figure the store stated', () => {
    // At the bound the guard already reads on its own, so a claim beside it changes the refusal's
    // certainty and not its existence: what the claim buys is the case one receipt short.
    expect(intakeGuardRefusal(atTheBound, held(BOUND))?.retained).toBe(BOUND);
    expect(intakeGuardRefusal(atTheBound, held(BOUND), 0, 2)?.retained).toBe(BOUND);
    expect(intakeGuardRefusal(atTheBound, held(1), 0, 2)?.refusesAt).toBe(BOUND);
  });

  it('says nothing about capacity for a policy bounded on one side, and for the opt-in', () => {
    expect(intakeGuardRefusal({ retention: { maxCount: BOUND, time: retention.time } }, held(2), 0, 4)).toBeNull();
    expect(
      intakeGuardRefusal({ retention: { maxAgeSeconds: TEN_YEARS_SECONDS, time: retention.time } }, held(2), 0, 4),
    ).toBeNull();
    expect(intakeGuardRefusal({ ...atTheBound, growPastGuard: true }, held(2), 0, 4)).toBeNull();
    // No claim and no threshold reached is the ordinary serving state, unchanged by the new argument.
    expect(intakeGuardRefusal(atTheBound, held(0), 0, 0)).toBeNull();
  });
});

describe('a completion admitted while another holds its claim', () => {
  it('refuses the second one before its own upstream call', async () => {
    const upstream = parkedBackend();
    const store = openMemoryReceiptStore({ retention });
    await fill(store, BOUND - 1);
    const s = await serving(atTheBound, { store, upstream });
    try {
      const first = s.complete('parked in the upstream');
      await s.settle(() => upstream.calls() === 1, 'the first completion reached the upstream');

      // The claim is all the second decision can see: the store has filed nothing more, and its
      // retained set is still one receipt short of the point the guard reads from.
      expect(await retained(store)).toEqual({ from: STAMP, to: STAMP, count: BOUND - 1 });
      expect(s.reservations(), 'the parked completion holds its claim').toBe(1);
      // The assertion is taken the moment either outcome is observable, not after the answer arrives.
      // A guard that does not count the claim sends this completion on to the parked upstream, where it
      // waits for a release the case never makes, and the cell would then report its own timeout
      // instead of the claim it disproved.
      let decided = false;
      const pending = s.complete('refused at the boundary').then((answer) => {
        decided = true;
        return answer;
      });
      await s.settle(() => decided || upstream.calls() > 1, 'the second completion was decided');
      expect(upstream.calls(), 'the excess never asked for the inference it would have paid for').toBe(1);
      const second = await pending;
      expect(second.statusCode).toBe(429);
      expect(second.code).toBe('RECEIPT_WINDOW_UNHOLDABLE');
      expect(second.message).toContain('1 completion is admitted ahead of this one and counted beside them');

      upstream.releaseAll();
      const served = await first;
      expect(served.statusCode, 'and the completion that claimed is served').toBe(200);
      expect(await retained(store), 'one receipt landed, not two').toEqual({ from: STAMP, to: STAMP, count: BOUND });
      expect((await store.chainState()).retired.byCount, 'nothing inside the period was shed').toBe(0);
      await s.settle(() => s.reservations() === 0, 'the served completion gave its claim back');
    } finally {
      await s.close();
    }
  });

  it('files at most one receipt when two store reads are released together', async () => {
    // The interleaving the register states, built rather than waited for: both completions claim,
    // both are then parked before the store answers, and the gate lets both readings through at one
    // instant. Which of the two is turned away depends on the order the loop runs them in, so the
    // assertions are about how many fit: one may file, and the bound is never passed.
    const upstream = answering();
    const inner = openMemoryReceiptStore({ retention });
    await fill(inner, BOUND - 1);
    const gate = deferred();
    let arrivals = 0;
    const store = windowBarrier(inner, () => {
      arrivals += 1;
    }, gate);
    const s = await serving(atTheBound, { store, upstream });
    try {
      const pair = Promise.all([s.complete('first of the pair'), s.complete('second of the pair')]);
      await s.settle(() => arrivals === 2, 'both completions were deciding on the same retained set');
      gate.resolve();
      const [one, two] = await pair;
      const served = [one, two].filter((answer) => answer.statusCode === 200);
      const refused = [one, two].filter((answer) => answer.code === 'RECEIPT_WINDOW_UNHOLDABLE');
      expect(served.length, 'at most one receipt fits under the bound').toBeLessThanOrEqual(1);
      expect(refused.length + served.length, 'and each of the two was answered').toBe(2);
      expect(upstream.calls(), 'a completion refused on capacity never asks for the inference').toBeLessThanOrEqual(1);
      upstream.releaseAll();
      await Promise.allSettled([one, two]);
      expect((await inner.chainState()).retired.byCount, 'and nothing inside the period is shed').toBe(0);
      expect(await retained(inner), 'the retained set stays at or under its bound').toMatchObject({ count: BOUND });
      await s.settle(() => s.reservations() === 0, 'both claims are given back');
    } finally {
      gate.resolve();
      await s.close();
    }
  });
});

describe('the claim is given back on every way a completion ends', () => {
  const directories: string[] = [];
  async function emptyDir(): Promise<string> {
    const dir = await mkdtemp(join(tmpdir(), 'ashaveri-intake-reservation-'));
    directories.push(dir);
    return dir;
  }
  afterEach(async () => {
    await Promise.all(directories.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
  });

  it('once its receipt is filed, which is when the count carries it', async () => {
    const store = openMemoryReceiptStore({ retention });
    await fill(store, BOUND - 2);
    const s = await serving(atTheBound, { store });
    try {
      expect((await s.complete('served')).statusCode).toBe(200);
      await s.settle(() => s.reservations() === 0, 'the served completion holds nothing back');
      // The filed receipt carries the capacity now, and the next request is refused on that figure
      // alone: a claim kept past its own filing would bill the same receipt twice.
      expect(await retained(store)).toEqual({ from: STAMP, to: STAMP, count: BOUND - 1 });
      expect((await s.complete('the one that fits')).statusCode).toBe(200);
      expect(await retained(store)).toEqual({ from: STAMP, to: STAMP, count: BOUND });
      expect((await s.complete('one past the bound')).code).toBe('RECEIPT_WINDOW_UNHOLDABLE');
    } finally {
      await s.close();
    }
  });

  it('once its answer is handed to a writer that has not taken it, when the filing carries the count', async () => {
    // A deployer chooses the access-log writer, and a line that writer has not taken is an answer this
    // process has not delivered. Between the filing and that delivery the receipt already sits in the
    // set the guard reads, so holding the claim beside it bills one receipt to the bound twice and
    // turns away a completion the durability policy has room for. Nothing here reaches into the store
    // or the gateway: the only outward sign of an admission no caller was told about is the upstream it
    // reached, which is what the case reads.
    const store = openMemoryReceiptStore({ retention });
    await fill(store, 1);
    const writer = slowLog();
    const upstream = answering();
    const s = await serving(atTheBound, { store, upstream, accessLog: writer.log });
    const settled = (promise: Promise<Answer>): Promise<Answer | null> =>
      promise.then(
        (answer) => answer,
        () => null,
      );
    // Neither answer is awaited before the second decision is taken: a response the writer is still
    // holding open is the state the claim is measured against.
    const first = settled(s.complete('filed, still being answered'));
    try {
      await s.settle(() => writer.state.handedOver, 'the first receipt was filed and its answer handed over');
      expect(await retained(store), 'the filing, not the claim, is what the figures now read').toEqual({
        from: STAMP,
        to: STAMP,
        count: 2,
      });
      expect(upstream.calls(), 'and one completion is all that has been asked for').toBe(1);

      const second = settled(s.complete('the completion the bound still has room for'));
      await s.settle(() => upstream.calls() === 2, 'the second completion was admitted rather than billed twice');
      writer.release.resolve();
      const [one, two] = [await first, await second];
      expect(one?.statusCode, 'both answers reach their callers once the writer takes the line').toBe(200);
      expect(two?.statusCode).toBe(200);
      expect(await retained(store)).toEqual({ from: STAMP, to: STAMP, count: BOUND });
    } finally {
      writer.release.resolve();
      await s.close();
    }
  });

  it('on a completion the guard itself refuses', async () => {
    const store = openMemoryReceiptStore({ retention });
    await fill(store, BOUND);
    const s = await serving(atTheBound, { store });
    try {
      expect((await s.complete('refused')).code).toBe('RECEIPT_WINDOW_UNHOLDABLE');
      await s.settle(() => s.reservations() === 0, 'a refusal took no capacity with it');
      expect(s.upstream.calls()).toBe(0);
    } finally {
      await s.close();
    }
  });

  it('on a completion the deployment rate bound refuses after the claim was taken', async () => {
    // The claim is taken ahead of the deployment-wide bound, so the arm behind it is a failure path
    // like every other one: the completion is answered with a 429 and files nothing, and the capacity
    // it claimed has to be back where it started or the next hundred requests pay for it.
    const store = openMemoryReceiptStore({ retention });
    const s = await serving(atTheBound, { store, perMinute: 2 });
    try {
      const answers = [];
      for (let index = 0; index < 6; index += 1) {
        answers.push(await s.complete(`spend ${String(index)}`));
      }
      expect(s.upstream.calls(), 'the rate bound is what answered the rest').toBe(2);
      expect(
        answers.filter((answer) => answer.code === 'DEPLOYMENT_RATE_LIMITED').length,
        'and it names itself, not the capacity guard',
      ).toBe(4);
      await s.settle(() => s.reservations() === 0, 'no claim outlived the request that took it');
    } finally {
      await s.close();
    }
  });

  it('on a completion whose upstream throws', async () => {
    const store = openMemoryReceiptStore({ retention });
    await fill(store, BOUND - 2);
    const failing: Parked = {
      calls: () => 1,
      releaseAll: () => undefined,
      backend: {
        async respond() {
          throw new Error('the upstream refused this completion');
        },
      },
    };
    const s = await serving(atTheBound, { store, upstream: failing });
    try {
      const answer = await s.complete('the upstream throws');
      expect(answer.statusCode, 'the failure still reaches the caller').toBeGreaterThanOrEqual(500);
      await s.settle(() => s.reservations() === 0, 'an errored completion files no receipt and keeps no claim');
      expect(await retained(store), 'and nothing was filed for it').toEqual({
        from: STAMP,
        to: STAMP,
        count: BOUND - 2,
      });
    } finally {
      await s.close();
    }
  });

  it('on a completion whose sync the volume refused', async () => {
    // The store's own seam, because a write this process asked for and did not get is exactly the
    // outcome a count must not remember: the receipt never reaches the index, so the figures say the
    // set is what it was, and the claim has to go back with it.
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir, retention });
    await fill(store, BOUND - 2);
    const s = await serving(atTheBound, { store });
    try {
      expect(await retained(store), 'the prefill reached the volume').toEqual({
        from: STAMP,
        to: STAMP,
        count: BOUND - 2,
      });
      const settled = durabilityForTesting(store, 'rcpt_prefill_0');
      expect(settled, 'and the store can say how far its sync reached the record it filed').not.toBeNull();
      if (settled === null) throw new Error('the filed record carries no durability position');
      expect(settled.recordEnd <= settled.syncedThrough, 'the sync reached past that record').toBe(true);

      failNextSyncForTesting(store);
      const answer = await s.complete('the refused sync');
      expect(answer.statusCode, 'a store that cannot write answers its caller').toBeGreaterThanOrEqual(500);
      expect(await retained(store), 'and the record never entered the index the figures read').toEqual({
        from: STAMP,
        to: STAMP,
        count: BOUND - 2,
      });
      await s.settle(() => s.reservations() === 0, 'and the claim it took is given back');

      // The same refusal at the store's own seam, where the id is one the case can name: a write the
      // volume refused leaves no position behind, which is why a count built from that index cannot
      // remember the receipt.
      failNextSyncForTesting(store);
      await expect(store.put('rcpt_refused_sync', Uint8Array.from([9, 8, 7]), STAMP)).rejects.toThrow(/sync/u);
      expect(durabilityForTesting(store, 'rcpt_refused_sync'), 'no position for a refused write').toBeNull();
      expect(await retained(store)).toEqual({ from: STAMP, to: STAMP, count: BOUND - 2 });
    } finally {
      await s.close();
    }
  });

  it('on a caller that stops reading mid-stream', async () => {
    // Over a socket, and not through the injector: the cancellation arm is a response's `close`
    // without its `finish`, which is the one ending an in-process answer never produces. The stream is
    // released only after the assertions, so the claim is demonstrably live while the caller walks
    // away from it, and no receipt can have landed while it is parked.
    const store = openMemoryReceiptStore({ retention });
    await fill(store, BOUND - 2);
    const framed = deferred();
    const rest = deferred();
    const streamed: Parked = {
      calls: () => 1,
      releaseAll: () => rest.resolve(),
      backend: {
        async respond() {
          return {
            status: 200,
            contentType: 'text/event-stream',
            usage: Promise.resolve({ model: 'mock-model-1', promptTokens: 1, completionTokens: 1 }),
            chunks: (async function* () {
              yield Buffer.from('data: {"text":"first"}\n\n');
              framed.resolve();
              await rest.promise;
              yield Buffer.from('data: [DONE]\n\n');
            })(),
          };
        },
      },
    };
    const s = await serving(atTheBound, { store, upstream: streamed });
    const socket = new net.Socket();
    try {
      const address = await s.h.app.listen({ port: 0, host: '127.0.0.1' });
      const port = Number(new URL(address).port);
      const body = `${BODY.slice(0, -1)},"stream":true}`;
      await new Promise<void>((resolve, reject) => {
        socket.once('connect', () => resolve());
        socket.once('error', (error) => reject(error));
        socket.connect(port, '127.0.0.1');
      });
      const signed = s.h.signFor(CREDENTIAL, 'POST', TARGET, body);
      socket.write(
        `POST ${TARGET} HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-type: application/json\r\n` +
          `authorization: ${signed.authorization}\r\nx-ashaveri-nonce: ${signed['x-ashaveri-nonce']}\r\n` +
          `content-length: ${String(Buffer.byteLength(body))}\r\n\r\n${body}`,
      );
      await framed.promise;
      await s.settle(() => s.reservations() === 1, 'the parked stream still holds its claim');
      expect(await retained(store), 'and nothing has been filed for it yet').toEqual({
        from: STAMP,
        to: STAMP,
        count: BOUND - 2,
      });
      socket.destroy();
      await s.settle(() => s.reservations() === 0, 'a caller that stops reading gives the capacity back');
      expect(await retained(store), 'and the response that never ended files no receipt').toEqual({
        from: STAMP,
        to: STAMP,
        count: BOUND - 2,
      });
    } finally {
      socket.destroy();
      rest.resolve();
      await s.close();
    }
  });
});
