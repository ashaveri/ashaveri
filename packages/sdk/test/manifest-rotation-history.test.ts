import { describe, expect, it } from 'vitest';
import { hashRequest, MANIFEST_GENESIS_PREV, signingKeyFromSeed, toHex, type SigningKey } from '@ashaveri/receipt';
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
 * One limit runs through these cases, and it is now the rule rather than the open question it was when this file
 * was written: the ordering member compares epochs, so a higher epoch used to be adopted whatever its `keys[]` held,
 * and a document naming one window at a higher epoch therefore replaced a longer history. That is measured here in
 * both directions. A client holding a history refuses a document whose chain does not extend it, naming the epoch
 * that stopped being declared, and a client holding nothing adopts the same bytes, because a genuinely fresh volume
 * states a one-entry history beginning at the digest of no entries and there is no document that can tell a
 * deployment that retired an epoch from a deployment that started after it. What the client's own history decides is
 * whether the second document is a continuation, which is the one question a reader is entitled to ask of a chain.
 *
 * One arm these cases do not have, and the reason is worth the sentence rather than a silent gap: a served row
 * carrying the same `kid`, `publicKey`, `epk` and `validFrom` as the held row at its position while stating a
 * different `prev` is no document any caller can build. Both rows arrive through `parseManifest`, which demands
 * that each document chain from the digest of no entries, so two documents agreeing about the rows above a
 * position agree about their digest, and the only document stating otherwise is one whose own chain does not
 * reproduce. The member is compared anyway, and the reason that comparison can never be the only thing failing
 * is written beside the code that runs it.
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
/** The same journal two rotations on, which is what a held history looks like from the client's side. */
const JOURNALED_THREE = sealedManifest({
  epoch: 3,
  keys: [
    keyEntry(RECEIPT_KEY, { epk: 1, validFrom: EPOCH_ONE_OPENS }),
    keyEntry(ROTATED_KEY, { epk: 2, validFrom: ROTATION_OPENS }),
    keyEntry(THIRD_EPOCH_KEY, { epk: 3, validFrom: ROTATION_OPENS + 600 }),
  ],
});
/**
 * One row at epoch 3, digesting the empty prefix. A deployment on a fresh volume whose journal recorded nothing
 * before its own boot serves exactly these bytes, and they chain perfectly: the only thing they lack is the
 * history another volume wrote.
 */
const FRESH_VOLUME_AT_THREE = journaledFrom(3, THIRD_EPOCH_KEY, ROTATION_OPENS + 600);
/** Epoch 2 of the held history, declared under a key the held history does not name. */
const REPLACED_SECOND_ROW = sealedManifest({
  epoch: 2,
  keys: [
    keyEntry(RECEIPT_KEY, { epk: 1, validFrom: EPOCH_ONE_OPENS }),
    keyEntry(THIRD_EPOCH_KEY, { epk: 2, validFrom: ROTATION_OPENS }),
  ],
});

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

/** The refusal a refresh answers with, so a case can name the sentence it refused on rather than a stack trace. */
async function refusal(promise: Promise<unknown>): Promise<SdkError> {
  try {
    await promise;
  } catch (err) {
    if (err instanceof SdkError) return err;
    throw err;
  }
  throw new Error('the client accepted a refresh this case expects it to refuse');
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

  it('refuses a higher epoch whose chain drops one it holds, and keeps the longer history', async () => {
    // The measured case this rule exists for. The served document chains perfectly over its own single row and
    // states the genesis digest beside it, so nothing about it is malformed: it simply names neither of the two
    // epochs this client was given, and adopting it would turn every receipt of both into an epoch this
    // deployment never had. That is the identical refusal a forged document would produce, which is why the
    // client's own history, not the document's shape, is what decides.
    const { session, calls } = sessionAcross([JOURNALED_ONE, JOURNALED_TWO, FRESH_VOLUME_AT_THREE]);
    await session.manifest();
    expect((await session.refreshManifest()).epk).toBe(2);
    const before = await session.verifyReceipted(presented(RECEIPT_KEY, 1, ISSUED_BEFORE));
    expect(toHex(before.header.kid)).toBe(toHex(RECEIPT_KEY.kid));

    const err = await refusal(session.refreshManifest());
    expect(err.code).toBe('MANIFEST_EPOCH_DISAGREES');
    expect(err.message).toContain('does not extend');
    expect(err.message).toContain('position 0 of that history is epoch 1');
    expect(err.message).toContain('names epoch 3 there');
    expect(err.message).toContain('epochs 1 and 2');

    // The refused document is never installed, so both held epochs go on answering as they did before it.
    expect((await session.manifest()).epk).toBe(2);
    expect((await session.manifest()).epochs).toEqual([
      { epoch: 1, validFrom: EPOCH_ONE_OPENS, validTo: ROTATION_OPENS, kids: [toHex(RECEIPT_KEY.kid)] },
      { epoch: 2, validFrom: ROTATION_OPENS, validTo: null, kids: [toHex(ROTATED_KEY.kid)] },
    ]);
    const kept = await session.verifyReceipted(presented(RECEIPT_KEY, 1, ISSUED_BEFORE));
    expect(toHex(kept.header.kid)).toBe(toHex(RECEIPT_KEY.kid));
    expect(await session.adjudicateEpoch(claim(ROTATED_KEY, 2, ISSUED_AFTER))).toMatchObject({ ok: true });
    // The epoch the refused document named is still the one this client has never been told about, which is the
    // honest answer: the refusal kept the history rather than replacing it with a shorter one.
    expect(await session.adjudicateEpoch(claim(THIRD_EPOCH_KEY, 3, ROTATION_OPENS + 660))).toMatchObject({
      ok: false,
      code: 'MANIFEST_EPOCH_UNDECLARED',
    });
    expect(calls()).toBe(3);
  });

  it('adopts a higher epoch whose chain carries the whole history and adds to it', async () => {
    // The other side of one comparison: nothing is dropped, so the document extends what the client holds and is
    // adopted, and all three epochs place afterwards. A rule that refused a longer chain as readily as a shorter
    // one would make a rotation unadoptable, which is the failure this arm holds open.
    const { session, calls } = sessionAcross([JOURNALED_TWO, JOURNALED_THREE]);
    expect((await session.manifest()).epk).toBe(2);
    const extended = await session.refreshManifest();
    expect(extended.epk).toBe(3);
    expect(extended.epochs).toEqual([
      { epoch: 1, validFrom: EPOCH_ONE_OPENS, validTo: ROTATION_OPENS, kids: [toHex(RECEIPT_KEY.kid)] },
      { epoch: 2, validFrom: ROTATION_OPENS, validTo: ROTATION_OPENS + 600, kids: [toHex(ROTATED_KEY.kid)] },
      { epoch: 3, validFrom: ROTATION_OPENS + 600, validTo: null, kids: [toHex(THIRD_EPOCH_KEY.kid)] },
    ]);
    for (const [key, epoch, issuedAt] of [
      [RECEIPT_KEY, 1, ISSUED_BEFORE],
      [ROTATED_KEY, 2, ISSUED_AFTER],
      [THIRD_EPOCH_KEY, 3, ROTATION_OPENS + 660],
    ] as const) {
      const verdict = await session.adjudicateEpoch(claim(key, epoch, issuedAt));
      expect(verdict).toMatchObject({ ok: true, basis: 'windows', epoch });
      if (!verdict.ok) throw new Error('an epoch of an adopted chain refused a receipt signed inside it');
      const verified = await session.verifyReceipted(presented(key, epoch, issuedAt));
      expect(toHex(verified.header.kid)).toBe(toHex(key.kid));
    }
    expect(calls()).toBe(2);
  });

  it('adopts a one-entry history at the digest of no entries on a client that holds nothing', async () => {
    // The same bytes the first case refuses, reached the other way round. A session with no adopted history has
    // no chain to extend, and refusing for it would make a fresh volume unadoptable at the moment it is started,
    // which is the state every deployment is in once. That the document states the constant rather than merely
    // parsing is part of the claim, so the constant is read back off the adopted rows.
    const { session, calls } = sessionAcross([FRESH_VOLUME_AT_THREE]);
    const adopted = await session.refreshManifest();
    expect(adopted.epk).toBe(3);
    expect(adopted.keys.map((key) => key.prev)).toEqual([MANIFEST_GENESIS_PREV]);
    expect(adopted.epochs).toEqual([
      { epoch: 3, validFrom: ROTATION_OPENS + 600, validTo: null, kids: [toHex(THIRD_EPOCH_KEY.kid)] },
    ]);
    expect(await session.adjudicateEpoch(claim(THIRD_EPOCH_KEY, 3, ROTATION_OPENS + 660))).toMatchObject({
      ok: true,
      basis: 'windows',
      superseded: false,
    });
    expect(calls()).toBe(1);
  });

  it('refuses a served chain that is the held history with its newest row gone', async () => {
    // The pure drop, with nothing foreign about it: the served rows are the held rows, truncated, at the epoch
    // the client already holds. A comparison that walked the served chain instead of the held one would call
    // this a continuation, because every row it does read is a row the client has, and the epoch that stopped
    // being declared is the one that is simply absent.
    const { session, calls } = sessionAcross([
      JOURNALED_TWO,
      sealedManifest({ epoch: 2, keys: [keyEntry(RECEIPT_KEY, { epk: 1, validFrom: EPOCH_ONE_OPENS })] }),
    ]);
    await session.manifest();
    const err = await refusal(session.refreshManifest());
    expect(err.code).toBe('MANIFEST_EPOCH_DISAGREES');
    expect(err.message).toContain('does not extend');
    expect(err.message).toContain('position 1 of that history is epoch 2');
    expect(err.message).toContain('names nothing there');
    expect(err.message).toContain('stop declaring epoch 2');
    // The superseded epoch keeps answering, which is the whole point of refusing.
    const kept = await session.verifyReceipted(presented(RECEIPT_KEY, 1, ISSUED_BEFORE));
    expect(toHex(kept.header.kid)).toBe(toHex(RECEIPT_KEY.kid));
    expect(await session.adjudicateEpoch(claim(ROTATED_KEY, 2, ISSUED_AFTER))).toMatchObject({ ok: true });
    expect(calls()).toBe(2);
  });

  it('refuses a document that declares no epochs at all to a client holding a history', async () => {
    // Two arms, because a no-epoch document reaches this client under two different epochs and only one of the
    // two sentences the client says is new. Below the epoch held, the ordering rule already answered and answers
    // first: the served `epk` is lower, so the document is a stale answer at the route whatever its rows hold.
    const stale = sessionAcross([JOURNALED_TWO, sealedManifest({ epoch: 1 })]);
    expect((await stale.session.manifest()).epk).toBe(2);
    const staleErr = await refusal(stale.session.refreshManifest());
    expect(staleErr.code).toBe('MANIFEST_EPOCH_DISAGREES');
    expect(staleErr.message).toContain('below the epoch');
    expect(staleErr.message).not.toContain('does not extend');
    expect((await stale.session.manifest()).epochs).toHaveLength(2);
    expect(stale.calls()).toBe(2);

    // At the epoch held the ordering rule has nothing to say, and the chain rule does: a document naming no
    // epoch-shaped entry extends a two-entry history by nothing, so it drops both. This is the same refusal
    // stated as the rule, not a second rule about the windowless shape, which is what a manifest that stopped
    // declaring windows would otherwise need to be answered at all.
    const silent = sessionAcross([JOURNALED_TWO, sealedManifest({ epoch: 2 })]);
    expect((await silent.session.manifest()).epk).toBe(2);
    const silentErr = await refusal(silent.session.refreshManifest());
    expect(silentErr.code).toBe('MANIFEST_EPOCH_DISAGREES');
    expect(silentErr.message).toContain('does not extend');
    expect(silentErr.message).toContain('epoch 1');
    expect(silentErr.message).toContain('names nothing');
    expect((await silent.session.manifest()).epk).toBe(2);
    expect(silent.calls()).toBe(2);
  });

  it('refuses a chain that keeps the epochs it holds and declares one of them under another key', async () => {
    // Not a dropped row but a replaced one, which the rule names in the same breath: two statements of epoch 2
    // that disagree about which key signed it are the disagreement `MANIFEST_EPOCH_DISAGREES` already means, and
    // a client that adopted the second would verify a retired key's receipts against a stranger's public half.
    const { session, calls } = sessionAcross([JOURNALED_TWO, REPLACED_SECOND_ROW]);
    await session.manifest();
    const err = await refusal(session.refreshManifest());
    expect(err.code).toBe('MANIFEST_EPOCH_DISAGREES');
    expect(err.message).toContain('does not extend');
    expect(err.message).toContain('another key or start');
    expect(err.message).toContain('epoch 2');
    expect((await session.manifest()).keys.map((key) => key.kid)).toEqual([
      toHex(RECEIPT_KEY.kid),
      toHex(ROTATED_KEY.kid),
    ]);
    expect(calls()).toBe(2);
  });
});
