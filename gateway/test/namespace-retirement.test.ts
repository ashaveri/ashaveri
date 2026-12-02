import { afterEach, describe, expect, it } from 'vitest';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { hashRequest, signingKeyFromSeed } from '@ashaveri/receipt';
import { RECEIPT_ID_TAG_HEX_CHARS, ReceiptNamespace } from '../src/access.js';
import { mockDeployment } from '../src/deployment.js';
import { openFileReceiptStore, type ReceiptStore } from '../src/store.js';
import { fixedClock, generated, harness, nonceAt, type Harness } from './helpers.js';

/**
 * What a receipt address is worth once the seed that derived it retires.
 *
 * A receipt id is sixteen hex tag characters and then thirty-two freshly drawn ones. The tag is
 * `HMAC-SHA256(namespaceKey, credentialId)` truncated, and the namespace key is an HKDF over the deployment's
 * own Ed25519 seed, so the prefix of every id this gateway mints is a statement about the seed the process
 * held when it wrote it. That is what makes an id unguessable by a stranger, and it is what a rotation costs:
 * a new key means a new seed, a new seed means a new namespace key, and every id minted under the old one
 * carries a prefix this process can no longer produce for the credential that originally held it.
 *
 * The consequence is asserted here at the route a holder of an id actually uses, over one durable volume, so
 * the refusal cannot be an artefact of a store that lost its records. Two boots, two seeds, one credential
 * file, one `receipts.log`: the successor reads the predecessor's bytes back out of the same file and still
 * answers the old address as though nothing were there, because answering it any other way would tell a
 * caller that the bytes exist behind an address the caller was not given. Section 4.7 of
 * `docs/receipt-spec.md` states that rule, and this file is the cell behind it.
 */

const MODEL = 'mock-model-1';
const CREDENTIAL = 'namespace-retirement';
const REQUEST_BODY = `{"model":"${MODEL}","messages":[{"role":"user","content":"hello again"}]}`;
const FIRST_SEED = 'ashaveri-namespace-retirement-first-key';
const SECOND_SEED = 'ashaveri-namespace-retirement-second-key';

function utf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

interface Answer {
  readonly status: number;
  readonly id: string | null;
  readonly message: string;
}

interface Booted {
  /** The namespace key this process derives from the seed it signs with. */
  readonly namespace: ReceiptNamespace;
  /** The receipt store this boot opened over the shared volume. */
  readonly receipts: ReceiptStore;
  /** One completion served here, answered with the id this process minted for it. */
  complete(): Promise<string>;
  /** What the fetch route says about one id, when this credential presents itself. */
  fetch(id: string): Promise<Answer>;
  close(): Promise<void>;
}

const booted: Booted[] = [];
let ground: string | null = null;

afterEach(async () => {
  for (const one of booted.splice(0)) await one.close();
  if (ground !== null) {
    await rm(ground, { recursive: true, force: true });
    ground = null;
  }
});

/**
 * One process over one volume.
 *
 * `at` is the instant it starts serving, taken from the clock the harness pins rather than the wall, so the
 * two boots are two deployments rather than one deployment read at two times.
 */
async function boot(seedPhrase: string, at: number): Promise<Booted> {
  if (ground === null) throw new Error('a boot needs the volume a case made for it');
  const key = signingKeyFromSeed(hashRequest(utf8(seedPhrase)));
  const store = await openFileReceiptStore({ dir: join(ground, 'volume') });
  const deployment = mockDeployment({ key, epk: 1, time: fixedClock(() => at, 3) });
  const gateway: Harness = await harness({
    credentials: [generated(CREDENTIAL, ['read', 'complete'])],
    gateway: { deployment, store, time: fixedClock(() => at, 3) },
  });
  let presentations = 0;
  async function call(method: string, path: string, body: string | null): Promise<Answer & { raw: Uint8Array }> {
    const nonce = nonceAt(presentations, 0x6e);
    presentations += 1;
    const response = await gateway.app.inject({
      method: method as 'GET',
      url: path,
      headers: {
        ...(body === null ? {} : { 'content-type': 'application/json' }),
        ...gateway.signFor(CREDENTIAL, method, path, body, { nonce }),
      },
      ...(body === null ? {} : { payload: body }),
    });
    // Only a refusal is JSON here: a served receipt is the CBOR document itself, so the message is read
    // where the route says one and left empty where it says nothing.
    const isJson = typeof response.headers['content-type'] === 'string'
      && (response.headers['content-type'] as string).includes('application/json');
    const parsed = isJson
      ? (JSON.parse(response.payload || '{}') as { error?: { message?: string } })
      : {};
    return {
      status: response.statusCode,
      id: typeof response.headers['x-ashaveri-receipt-id'] === 'string'
        ? (response.headers['x-ashaveri-receipt-id'] as string)
        : null,
      message: parsed.error?.message ?? '',
      raw: new Uint8Array(response.rawPayload),
    };
  }
  return {
    namespace: new ReceiptNamespace(deployment.key),
    receipts: store,
    async complete() {
      const served = await call('POST', '/v1/chat/completions', REQUEST_BODY);
      if (served.status !== 200 || served.id === null) throw new Error(`no completion was served: ${served.status}`);
      return served.id;
    },
    async fetch(id) {
      const answered = await call('GET', `/v1/receipts/${id}`, null);
      return { status: answered.status, id: answered.id, message: answered.message };
    },
    async close() {
      await gateway.app.close();
    },
  };
}

describe('a receipt address once its seed has retired', () => {
  it(
    'stops resolving every id the retired seed tagged, and answers the holder with the absent-record refusal',
    async () => {
      ground = await mkdtemp(join(tmpdir(), 'ashaveri-namespace-retirement-'));
      await mkdir(join(ground, 'volume'));
      const first = await boot(FIRST_SEED, 1_772_000_000);
      booted.push(first);
      const oldId = await first.complete();
      // The address the predecessor minted is its own seed's statement about this credential.
      expect(oldId.slice(0, RECEIPT_ID_TAG_HEX_CHARS)).toBe(first.namespace.tagFor(CREDENTIAL));
      expect((await first.fetch(oldId)).status).toBe(200);

      // The successor: a rotated key, the same credential file, and the same durable volume, so every byte
      // the predecessor filed is still there to be read, and none of it is reachable by the old address.
      const second = await boot(SECOND_SEED, 1_772_001_600);
      booted.push(second);
      expect(second.namespace.tagFor(CREDENTIAL)).not.toBe(first.namespace.tagFor(CREDENTIAL));
      const held = await second.receipts.get(oldId);
      expect(held, 'the retirement must not be the thing that lost the receipt').not.toBeNull();

      const refused = await second.fetch(oldId);
      expect(refused.status).toBe(404);
      expect(refused.message).toBe(`no receipt for id ${oldId}`);
      // The same words an id nobody ever minted earns: the tag check is not permitted to report that bytes
      // exist behind an address the presenting credential does not hold.
      const neverMinted = await second.fetch('0'.repeat(oldId.length));
      expect(neverMinted.status).toBe(refused.status);
      expect(neverMinted.message).toBe(`no receipt for id ${'0'.repeat(oldId.length)}`);

      // And the route itself is healthy under the new seed: a fresh id, carrying the new tag, resolves.
      const freshId = await second.complete();
      expect(freshId.slice(0, RECEIPT_ID_TAG_HEX_CHARS)).toBe(second.namespace.tagFor(CREDENTIAL));
      expect((await second.fetch(freshId)).status).toBe(200);
    },
  );
});
