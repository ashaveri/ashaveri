import { describe, expect, it } from 'vitest';
import { SdkError } from '../src/errors.js';
import { GatewaySession } from '../src/gateway.js';
import { MANIFEST_BASE_URL, MANIFEST_KEY, pinMap, plainManifest, sealedManifest } from './manifest-documents.js';

/**
 * What a client does about the manifest route after an answer it did not want.
 *
 * A long-lived client holds one manifest, and the route that states it can be briefly wrong: a socket that
 * drops, a deployment restarting behind a load balancer, a 503 from an intermediary that never reached the
 * gateway. A cache that keeps the first answer whatever it was turns one such moment into a permanent state,
 * because a rejected promise is a value like a resolved one and the memo cannot tell them apart. The rule
 * this suite holds is the narrow one: a read that failed states nothing, so it is not kept, and a read that
 * succeeded is kept and fetched once, because a manifest is the deployment's statement about itself rather
 * than a per-request nonce.
 *
 * The two failure arms are separate cells because the client raises them apart: a `fetch` that throws is
 * wrapped at one site and a non-2xx status at another, and a fix that cleared the memo on only one of them
 * would leave the other poisoning the session. Both messages are named in the assertions so a refusal that
 * changed shape is visible rather than absorbed by a code that covers both.
 */

type Outcome = { readonly kind: 'body'; readonly bytes: Uint8Array } | { readonly kind: 'status'; readonly status: number } | { readonly kind: 'throw' };

/**
 * A transport that answers the manifest route once per scripted outcome and throws on a call past the end of
 * the script, so a suite that fetches more than it planned for fails loudly instead of re-serving the last
 * body it was given.
 */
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
    if (outcome.kind === 'status') return new Response('manifest unavailable', { status: outcome.status });
    return new Response(outcome.bytes, { status: 200 });
  };
  return { fetchImpl, calls: () => index };
}

async function refusal(promise: Promise<unknown>): Promise<SdkError> {
  try {
    await promise;
  } catch (err) {
    if (err instanceof SdkError) return err;
    throw err;
  }
  throw new Error('the client accepted a read this case expects it to refuse');
}

describe('a manifest read that failed', () => {
  it('is retried by the next call after the transport throws', async () => {
    const { fetchImpl, calls } = scripted([{ kind: 'throw' }, { kind: 'body', bytes: plainManifest() }]);
    const session = new GatewaySession(MANIFEST_BASE_URL, { fetchImpl });
    const first = await refusal(session.manifest());
    expect(first.code).toBe('GATEWAY_ERROR');
    expect(first.message).toContain('cannot fetch deployment manifest');
    expect((await session.manifest()).iss).toBe('dpl-manifestseal');
    expect(calls()).toBe(2);
  });

  it('is retried by the next call after a failure status', async () => {
    const { fetchImpl, calls } = scripted([{ kind: 'status', status: 503 }, { kind: 'body', bytes: plainManifest() }]);
    const session = new GatewaySession(MANIFEST_BASE_URL, { fetchImpl });
    const first = await refusal(session.manifest());
    expect(first.code).toBe('GATEWAY_ERROR');
    expect(first.message).toContain('deployment manifest request failed with status 503');
    // The retry goes through the same reader the first attempt did, so the recovered document carries its
    // own authentication rather than a leftover of the failed attempt.
    const authentication = await session.manifestAuthentication();
    expect(authentication.sealed).toBe(false);
    expect(authentication.advisory).toContain('the deployment manifest is unsigned');
    expect((await session.manifest()).iss).toBe('dpl-manifestseal');
    // One attempt that failed, one that answered, and the two reads above served from the one that did.
    expect(calls()).toBe(2);
  });

  it('is shared by the callers waiting on the attempt in flight, and refused with it', async () => {
    const { fetchImpl, calls } = scripted([{ kind: 'status', status: 500 }, { kind: 'body', bytes: plainManifest() }]);
    const session = new GatewaySession(MANIFEST_BASE_URL, { fetchImpl });
    const [document, authentication] = await Promise.all([
      refusal(session.manifest()),
      refusal(session.manifestAuthentication()),
    ]);
    expect(document.code).toBe('GATEWAY_ERROR');
    expect(authentication.code).toBe('GATEWAY_ERROR');
    // One attempt, not one per caller: the in-flight read is still deduplicated, and only a failed one is
    // let go of.
    expect(calls()).toBe(1);
    expect((await session.manifest()).iss).toBe('dpl-manifestseal');
    expect(calls()).toBe(2);
  });

  it('leaves a read that succeeded cached, so recovery costs one fetch and nothing after it', async () => {
    const { fetchImpl, calls } = scripted([{ kind: 'status', status: 502 }, { kind: 'body', bytes: sealedManifest() }]);
    const session = new GatewaySession(MANIFEST_BASE_URL, {
      fetchImpl,
      policy: { manifestKeys: pinMap(MANIFEST_KEY) },
    });
    await refusal(session.manifest());
    for (let round = 0; round < 3; round++) {
      expect((await session.manifest()).iss).toBe('dpl-manifestseal');
      expect((await session.manifestAuthentication()).authenticated).toBe(true);
    }
    expect(calls()).toBe(2);
  });
});
