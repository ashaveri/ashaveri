import { describe, expect, it } from 'vitest';
import { hashRequest, signingKeyFromSeed, toHex, type SigningKey } from '@ashaveri/receipt';
import { SdkError } from '../src/errors.js';
import { GatewaySession } from '../src/gateway.js';
import type { AshaveriPolicy } from '../src/policy.js';
import {
  ISSUER,
  MANIFEST_BASE_URL,
  MANIFEST_KEY,
  RECEIPT_KEY,
  ROTATED_KEY,
  keyEntry,
  pinMap,
  receiptFor,
  sealedManifest,
} from './manifest-documents.js';

/**
 * What a client that stayed running across a rotation can still answer about a receipt from before it.
 *
 * The first half of this branch made a second read of the manifest route safe: a failed read is not kept, and a
 * refresh adopts a document only when its `epk` is not below the one held. Safety is half of what a long-lived
 * client needs. The other half is whether the document it adopts is still able to speak about the past, because
 * a manifest is where a verifier reads which key held which epoch: a client that adopted a rotated document and
 * then refused every receipt signed under the superseded key would have traded a stale cache for a useless one.
 *
 * The rotation history is the shape the gateway's own journal produces. `gateway/src/epoch-journal.ts` records
 * one entry per epoch a process signed under, and `gateway/src/server.ts` publishes those entries as `keys[]`,
 * each row carrying its `epk` and its `validFrom`, over a top-level `epk` of the current epoch. An absent journal
 * is today's document: one key, no epoch member on it, and so `epochs` read as null. The two documents below are
 * those two shapes, and the sequence between them is what a rotation looks like from the client's side.
 *
 * One limit runs through these cases and is asserted rather than assumed, because the format states no promise
 * on the point: the ordering rule compares epochs, so a higher epoch is adopted whatever its `keys[]` holds. A
 * document at a higher epoch naming fewer windows therefore replaces a longer history, and a client cannot tell
 * a deployment that retired an epoch from one whose journal starts later. The last case holds that open, in the
 * words of what the code does today, so the question reaches the owner as a measured behaviour rather than as a
 * hypothesis.
 */

/** The instant the first process began accepting signatures from its key, which opens its window. */
const EPOCH_ONE_OPENS = 1_772_000_000;
/** The instant the successor opened its own window, which is where the window above ends. */
const ROTATION_OPENS = EPOCH_ONE_OPENS + 600;
/** One receipt on each side of that instant. */
const ISSUED_BEFORE = EPOCH_ONE_OPENS + 60;
const ISSUED_AFTER = ROTATION_OPENS + 60;
const NONCE = new Uint8Array(16).fill(0x6c);
const RESPONSE_BYTES = new TextEncoder().encode('manifest-seal-response');

/** The key of a second rotation, for the case that moves past the one history this file declares. */
const THIRD_EPOCH_KEY: SigningKey = signingKeyFromSeed(
  hashRequest(new TextEncoder().encode('ashaveri-test-third-epoch-receipt-key')),
);

/** Today's document: the one key this process stands on, naming no epoch and so stating no window. */
const WINDOWLESS_ONE = sealedManifest({ epoch: 1 });
/** The same epoch once the volume keeps a journal: one row, and that row names its own start. */
const JOURNALED_ONE = sealedManifest({
  epoch: 1,
  keys: [keyEntry(RECEIPT_KEY, { epk: 1, validFrom: EPOCH_ONE_OPENS })],
});
/** The rotated journal, predecessor's row first, because the entries are published in the order recorded. */
const JOURNALED_TWO = sealedManifest({
  epoch: 2,
  keys: [
    keyEntry(RECEIPT_KEY, { epk: 1, validFrom: EPOCH_ONE_OPENS }),
    keyEntry(ROTATED_KEY, { epk: 2, validFrom: ROTATION_OPENS }),
  ],
});
/** A journal that starts at the epoch its own process opened: the shape a new volume serves. */
function journaledFrom(epoch: number, key: SigningKey, validFrom: number): Uint8Array {
  return sealedManifest({ epoch, keys: [keyEntry(key, { epk: epoch, validFrom })] });
}

/**
 * A transport answering the manifest route from a list of documents, one per read.
 *
 * This is the shape `manifest-refresh.test.ts` uses and it is repeated here rather than lifted into the shared
 * fixture, because the fixture module holds the single-document transport every older suite reads, and a helper
 * written for two files is a third file's reason to change.
 */
function scripted(documents: readonly Uint8Array[]): {
  readonly fetchImpl: typeof fetch;
  readonly calls: () => number;
} {
  let index = 0;
  const fetchImpl: typeof fetch = async (input) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (url !== `${MANIFEST_BASE_URL}/deployment-manifest`) {
      throw new Error(`this transport serves one deployment manifest, and was asked for ${url}`);
    }
    const bytes = documents[index];
    index += 1;
    if (bytes === undefined) throw new Error('this transport was asked more times than it was scripted for');
    return new Response(bytes, { status: 200 });
  };
  return { fetchImpl, calls: () => index };
}

/** The designations a deployment's own operator holds: who may seal the document, and whose keys sign receipts. */
const POLICY: AshaveriPolicy = {
  issuers: [ISSUER],
  manifestKeys: pinMap(MANIFEST_KEY),
  keys: pinMap(RECEIPT_KEY, ROTATED_KEY, THIRD_EPOCH_KEY),
};

function sessionAcross(documents: readonly Uint8Array[]): {
  readonly session: GatewaySession;
  readonly calls: () => number;
} {
  const { fetchImpl, calls } = scripted(documents);
  return { session: new GatewaySession(MANIFEST_BASE_URL, { fetchImpl, policy: POLICY }), calls };
}

/** One receipt, as its holder presents it: the bytes, and the four things a verifier needs beside them. */
function presented(key: SigningKey, epoch: number, issuedAt: number) {
  const receiptBytes = receiptFor({ key, epoch, issuedAt, nonce: NONCE });
  return {
    receiptBytes,
    nonce: NONCE,
    requestHash: hashRequest(new TextEncoder().encode('manifest-seal-request')),
    responseHash: hashRequest(RESPONSE_BYTES),
    responseBytes: RESPONSE_BYTES,
    // Read at the instant it was issued: these cases ask which key held which epoch, and a clock that ran
    // ahead of the receipt would answer a different question.
    nowMillis: issuedAt * 1000,
  };
}

function claim(key: SigningKey, epoch: number, issuedAt: number) {
  return { kid: toHex(key.kid), epoch, issuedAt };
}

describe('a rotation history a long-lived client can still resolve', () => {
  it('settles a receipt of the superseded epoch against the key that signed it, once the client has refreshed', async () => {
    const { session, calls } = sessionAcross([WINDOWLESS_ONE, JOURNALED_TWO]);
    expect((await session.manifest()).epk).toBe(1);
    expect((await session.refreshManifest()).epk).toBe(2);

    const verified = await session.verifyReceipted(presented(RECEIPT_KEY, 1, ISSUED_BEFORE));
    expect(toHex(verified.header.kid)).toBe(toHex(RECEIPT_KEY.kid));

    const verdict = await session.adjudicateEpoch(claim(RECEIPT_KEY, 1, ISSUED_BEFORE));
    expect(verdict).toMatchObject({
      ok: true,
      basis: 'windows',
      epoch: 1,
      kid: toHex(RECEIPT_KEY.kid),
      validFrom: EPOCH_ONE_OPENS,
      validTo: ROTATION_OPENS,
      superseded: true,
    });
    if (!verdict.ok) throw new Error('a receipt of a declared epoch was refused');
    expect(verdict.detail).toContain('superseded by 2');
    expect(calls()).toBe(2);
  });

  it('makes the published history observable on the held document, and costs one fetch for it', async () => {
    const { session, calls } = sessionAcross([WINDOWLESS_ONE, JOURNALED_TWO]);
    const held = await session.manifest();
    expect(held.epk).toBe(1);
    expect(held.epochs).toBeNull();
    expect(held.keys.map((key) => key.kid)).toEqual([toHex(RECEIPT_KEY.kid)]);

    const rotated = await session.refreshManifest();
    expect(rotated.epk).toBe(2);
    expect(rotated.epochs).toEqual([
      { epoch: 1, validFrom: EPOCH_ONE_OPENS, validTo: ROTATION_OPENS, kids: [toHex(RECEIPT_KEY.kid)] },
      { epoch: 2, validFrom: ROTATION_OPENS, validTo: null, kids: [toHex(ROTATED_KEY.kid)] },
    ]);
    expect(rotated.keys.map((key) => key.kid)).toEqual([toHex(RECEIPT_KEY.kid), toHex(ROTATED_KEY.kid)]);

    // The adopted document is the cached one, so every later reader answers from it without another fetch.
    expect((await session.manifest()).epk).toBe(2);
    expect(await session.adjudicateEpoch(claim(ROTATED_KEY, 2, ISSUED_AFTER))).toMatchObject({ ok: true });
    expect(calls()).toBe(2);
  });

  it('answers an epoch it has not been told about yet, and admits it after the refresh', async () => {
    // The cost of caching, stated as a behaviour: a client that never asks again holds a document that says
    // nothing about the epoch the deployment has moved to, and refuses a well-signed receipt for that silence.
    const { session } = sessionAcross([WINDOWLESS_ONE, JOURNALED_TWO]);
    await session.manifest();
    const before = await session.adjudicateEpoch(claim(ROTATED_KEY, 2, ISSUED_AFTER));
    expect(before).toMatchObject({ ok: false, code: 'MANIFEST_EPOCH_UNDECLARED', epoch: 2 });
    if (before.ok) throw new Error('an epoch the held document never named was admitted');
    expect(before.detail).toContain('this manifest declares one epoch, 1');

    await session.refreshManifest();
    expect(await session.adjudicateEpoch(claim(ROTATED_KEY, 2, ISSUED_AFTER))).toMatchObject({
      ok: true,
      basis: 'windows',
      epoch: 2,
      superseded: false,
    });
    const verified = await session.verifyReceipted(presented(ROTATED_KEY, 2, ISSUED_AFTER));
    expect(toHex(verified.header.kid)).toBe(toHex(ROTATED_KEY.kid));
  });

  it('reads the same old receipt on the stronger basis once the history arrives', async () => {
    // Both readings admit the receipt, and they are not the same statement: a windowless document attributes it
    // to the epoch the deployment is on and publishes no instant at all, while the journal publishes the window
    // it signed inside, which is what bounds how long a retired key is worth anything.
    const { session } = sessionAcross([WINDOWLESS_ONE, JOURNALED_TWO]);
    await session.manifest();
    const plain = await session.adjudicateEpoch(claim(RECEIPT_KEY, 1, ISSUED_BEFORE));
    expect(plain).toMatchObject({ ok: true, basis: 'current-epoch', validFrom: null, validTo: null, superseded: false });
    if (!plain.ok) throw new Error('the one epoch a windowless document states was refused');
    expect([plain.validFrom, plain.validTo]).toEqual([null, null]);

    await session.refreshManifest();
    const journalled = await session.adjudicateEpoch(claim(RECEIPT_KEY, 1, ISSUED_BEFORE));
    expect(journalled).toMatchObject({ ok: true, basis: 'windows', validFrom: EPOCH_ONE_OPENS, validTo: ROTATION_OPENS });
    if (!journalled.ok) throw new Error('a declared window refused a receipt inside it');
    expect([journalled.validFrom, journalled.validTo]).toEqual([EPOCH_ONE_OPENS, ROTATION_OPENS]);
  });

  it('adopts a higher epoch that names a shorter history, because no member promises a declared history stays declared', async () => {
    // The boundary of what the document can state, held open on purpose. Nothing in a manifest says that a
    // journal naming epoch 1 will go on naming it, so this client has no way to tell "the deployment retired
    // that epoch from its record" from "this answer came from a volume whose journal starts later", and the
    // ordering rule adopts the document in both readings because its epoch is higher. The consequence is
    // asserted here rather than argued in prose: after this adoption the receipts of both superseded epochs
    // answer the same refusal an undeclared epoch earns everywhere else in this suite.
    const { session, calls } = sessionAcross([
      JOURNALED_ONE,
      JOURNALED_TWO,
      journaledFrom(3, THIRD_EPOCH_KEY, ROTATION_OPENS + 600),
    ]);
    await session.manifest();
    expect((await session.refreshManifest()).epk).toBe(2);
    const settled = await session.verifyReceipted(presented(RECEIPT_KEY, 1, ISSUED_BEFORE));
    expect(toHex(settled.header.kid)).toBe(toHex(RECEIPT_KEY.kid));

    const shortened = await session.refreshManifest();
    expect(shortened.epk).toBe(3);
    expect(shortened.epochs).toEqual([
      { epoch: 3, validFrom: ROTATION_OPENS + 600, validTo: null, kids: [toHex(THIRD_EPOCH_KEY.kid)] },
    ]);
    for (const retired of [claim(RECEIPT_KEY, 1, ISSUED_BEFORE), claim(ROTATED_KEY, 2, ISSUED_AFTER)]) {
      const verdict = await session.adjudicateEpoch(retired);
      expect(verdict).toMatchObject({ ok: false, code: 'MANIFEST_EPOCH_UNDECLARED', epoch: retired.epoch });
      if (verdict.ok) throw new Error('an epoch this document stopped naming was admitted');
      expect(verdict.detail).toContain('which publishes 3');
    }
    expect(calls()).toBe(3);
  });
});
