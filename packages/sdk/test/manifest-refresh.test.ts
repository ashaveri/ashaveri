import { describe, expect, it } from 'vitest';
import { toHex } from '@ashaveri/receipt';
import { SdkError } from '../src/errors.js';
import { GatewaySession } from '../src/gateway.js';
import type { AshaveriPolicy } from '../src/policy.js';
import {
  MANIFEST_BASE_URL,
  MANIFEST_KEY,
  RECEIPT_KEY,
  ROTATED_KEY,
  STRANGER_KEY,
  keyEntry,
  pinMap,
  sealedManifest,
} from './manifest-documents.js';

/**
 * Reading the manifest route again, and what a client may do with the answer.
 *
 * A session caches a manifest because a manifest is a deployment's statement about itself rather than a
 * per-request value, and a long-lived client needs a way to ask again when the deployment rotates under it.
 * Asking again is only safe if the answer cannot move the client backwards: a manifest is the document a
 * verifier reads its key set and its epoch windows out of, so a client walked from epoch 4 to epoch 1 by an
 * answer at that route would go on refusing receipts signed after the rotation it already knows about, and
 * would read a retired key as the current one.
 *
 * The ordering member is the document's own `epk`. It is required by the parser, it is a non-negative
 * integer, and the specification states that a gateway publishes the value it was started with and never
 * changes it, so within one deployment a higher epoch is a later statement. No clock is consulted: a host
 * clock can be set back, a deployment's `validFrom` values are its own choice of instant, and neither is
 * evidence about which of two documents a refresh is allowed to adopt.
 *
 * The authentication half is not re-implemented here. A refresh runs the same reader a first read runs, so a
 * sealed document is verified under the key the policy designates before any ordering question is asked, and
 * an unsigned or stranger-sealed one is refused on the seal rather than on the epoch.
 */

type Outcome = { readonly kind: 'body'; readonly bytes: Uint8Array } | { readonly kind: 'throw' };

function scripted(outcomes: readonly Outcome[]): { readonly fetchImpl: typeof fetch; readonly calls: () => number } {
  let index = 0;
  const fetchImpl: typeof fetch = async (input) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (url !== `${MANIFEST_BASE_URL}/deployment-manifest`) {
      throw new Error(`this transport serves one deployment manifest, and was asked for ${url}`);
    }
    const outcome = outcomes[index];
    index += 1;
    if (outcome === undefined) throw new Error('this transport was asked more times than it was scripted for');
    if (outcome.kind === 'throw') throw new TypeError('connection reset by peer');
    return new Response(outcome.bytes, { status: 200 });
  };
  return { fetchImpl, calls: () => index };
}

const POLICY: AshaveriPolicy = { manifestKeys: pinMap(MANIFEST_KEY) };

async function refusal(promise: Promise<unknown>): Promise<SdkError> {
  try {
    await promise;
  } catch (err) {
    if (err instanceof SdkError) return err;
    throw err;
  }
  throw new Error('the client accepted a refresh this case expects it to refuse');
}

describe('a refresh that cannot move a client backwards', () => {
  it('refuses a manifest at a lower epoch than the one held and keeps the held document', async () => {
    const { fetchImpl, calls } = scripted([
      { kind: 'body', bytes: sealedManifest({ epoch: 3 }) },
      { kind: 'body', bytes: sealedManifest({ epoch: 2 }) },
    ]);
    const session = new GatewaySession(MANIFEST_BASE_URL, { fetchImpl, policy: POLICY });
    expect((await session.manifest()).epk).toBe(3);
    const err = await refusal(session.refreshManifest());
    expect(err.code).toBe('MANIFEST_EPOCH_DISAGREES');
    expect(err.message).toContain('epoch 2');
    expect(err.message).toContain('epoch 3');
    // The refused document is not installed, and both readers still answer from the one held.
    expect((await session.manifest()).epk).toBe(3);
    expect((await session.manifestAuthentication()).kid).toBe(toHex(MANIFEST_KEY.kid));
    expect(calls()).toBe(2);
  });

  it('refuses an epoch-0 manifest of the old shape arriving after a rotated one', async () => {
    // A manifest whose current epoch is 0 is not "unknown", it is the epoch the deployment stamps with, so a
    // client at epoch 1 has to be able to say it is older. Every manifest published before the rotation
    // members existed looks like this one, which is the case the refusal is really written for.
    const { fetchImpl, calls } = scripted([
      { kind: 'body', bytes: sealedManifest({ epoch: 1 }) },
      { kind: 'body', bytes: sealedManifest({ epoch: 0 }) },
    ]);
    const session = new GatewaySession(MANIFEST_BASE_URL, { fetchImpl, policy: POLICY });
    expect((await session.manifest()).epk).toBe(1);
    expect((await refusal(session.refreshManifest())).code).toBe('MANIFEST_EPOCH_DISAGREES');
    expect((await session.manifest()).epk).toBe(1);
    expect(calls()).toBe(2);
  });

  it('refuses a newer document its seal does not authenticate, rather than adopting it', async () => {
    const { fetchImpl, calls } = scripted([
      { kind: 'body', bytes: sealedManifest({ epoch: 1 }) },
      // Higher than the held epoch on purpose: a refresh that checked only the ordering member would walk
      // straight into a document this policy designates nobody to have signed.
      { kind: 'body', bytes: sealedManifest({ epoch: 9 }, STRANGER_KEY) },
    ]);
    const session = new GatewaySession(MANIFEST_BASE_URL, { fetchImpl, policy: POLICY });
    expect((await session.manifest()).epk).toBe(1);
    const err = await refusal(session.refreshManifest());
    expect(err.code).toBe('MANIFEST_NOT_AUTHENTICATED');
    expect(err.message).toContain(toHex(STRANGER_KEY.kid));
    expect((await session.manifest()).epk).toBe(1);
    expect((await session.manifestAuthentication()).kid).toBe(toHex(MANIFEST_KEY.kid));
    expect(calls()).toBe(2);
  });

  it('adopts a manifest at a higher epoch and answers from it without fetching again', async () => {
    const { fetchImpl, calls } = scripted([
      { kind: 'body', bytes: sealedManifest({ epoch: 1 }) },
      { kind: 'body', bytes: sealedManifest({ epoch: 2, keys: [keyEntry(ROTATED_KEY)] }) },
    ]);
    const session = new GatewaySession(MANIFEST_BASE_URL, { fetchImpl, policy: POLICY });
    expect((await session.manifest()).epk).toBe(1);
    expect((await session.refreshManifest()).epk).toBe(2);
    // The refreshed document is the cached one, so both readers move and neither re-fetches.
    expect((await session.manifest()).epk).toBe(2);
    expect((await session.manifest()).keys.map((key) => key.kid)).toEqual([toHex(ROTATED_KEY.kid)]);
    expect((await session.manifestAuthentication()).authenticated).toBe(true);
    expect(calls()).toBe(2);
  });

  it('adopts a document at the epoch it holds, because no member orders two documents inside one epoch', async () => {
    // The boundary of the rule, held in place so that a later hand who finds a finer ordering signal has the
    // row to change rather than a silence: a deployment that adds a key without rotating states no epoch
    // under which that key signed, so the only thing a client can say about the two documents is that the
    // served one is not older.
    const { fetchImpl, calls } = scripted([
      { kind: 'body', bytes: sealedManifest({ epoch: 2, keys: [keyEntry(RECEIPT_KEY)] }) },
      { kind: 'body', bytes: sealedManifest({ epoch: 2, keys: [keyEntry(RECEIPT_KEY), keyEntry(ROTATED_KEY)] }) },
    ]);
    const session = new GatewaySession(MANIFEST_BASE_URL, { fetchImpl, policy: POLICY });
    expect((await session.manifest()).keys).toHaveLength(1);
    expect((await session.refreshManifest()).keys).toHaveLength(2);
    expect((await session.manifest()).keys.map((key) => key.kid)).toEqual([
      toHex(RECEIPT_KEY.kid),
      toHex(ROTATED_KEY.kid),
    ]);
    expect(calls()).toBe(2);
  });

  it('has nothing to compare against on a session that never read, and installs the answer', async () => {
    const { fetchImpl, calls } = scripted([{ kind: 'body', bytes: sealedManifest({ epoch: 7 }) }]);
    const session = new GatewaySession(MANIFEST_BASE_URL, { fetchImpl, policy: POLICY });
    expect((await session.refreshManifest()).epk).toBe(7);
    expect((await session.manifest()).epk).toBe(7);
    expect(calls()).toBe(1);
  });

  it('sets no floor from a read that failed, so a refresh after one recovers', async () => {
    const { fetchImpl, calls } = scripted([{ kind: 'throw' }, { kind: 'body', bytes: sealedManifest({ epoch: 0 }) }]);
    const session = new GatewaySession(MANIFEST_BASE_URL, { fetchImpl, policy: POLICY });
    expect((await refusal(session.manifest())).code).toBe('GATEWAY_ERROR');
    expect((await session.refreshManifest()).epk).toBe(0);
    expect((await session.manifest()).epk).toBe(0);
    expect(calls()).toBe(2);
  });

  it('does not inherit the failure of a read still in flight when it is asked in the same moment', async () => {
    // The refresh has to answer its own question. A held read that is about to fail has stated no epoch, so
    // waiting on it would make a transport failure the refresh's own refusal, which is the poisoning this
    // branch exists to remove, arriving one method later.
    const { fetchImpl, calls } = scripted([{ kind: 'throw' }, { kind: 'body', bytes: sealedManifest({ epoch: 4 }) }]);
    const session = new GatewaySession(MANIFEST_BASE_URL, { fetchImpl, policy: POLICY });
    const inFlight = session.manifest().catch((err: unknown) => err);
    const refreshed = await session.refreshManifest();
    expect(refreshed.epk).toBe(4);
    expect(await inFlight).toBeInstanceOf(SdkError);
    expect(calls()).toBe(2);
  });
});
