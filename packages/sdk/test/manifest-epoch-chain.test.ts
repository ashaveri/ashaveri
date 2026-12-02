import { describe, expect, it } from 'vitest';
import { MANIFEST_GENESIS_PREV, manifestPrevDigest, toHex } from '@ashaveri/receipt';
import { readDeploymentManifest } from '../src/manifest-auth.js';
import { SdkError } from '../src/errors.js';
import { parseManifest } from '../src/manifest.js';
import {
  ISSUER,
  MANIFEST_KEY,
  RECEIPT_KEY,
  ROTATED_KEY,
  THIRD_RECEIPT_KEY,
  keyEntry,
  pinMap,
  plainManifest,
  sealedManifest,
} from './manifest-documents.js';

/**
 * The chain a reader checks: that the history a manifest states is the history it says it is.
 *
 * Section 4.4 states what a `keys[]` entry means. It has to state something beside that, or a client cannot
 * tell a fresh volume from a deployment that stopped naming epochs it once named: each entry digests the
 * entries above it. This suite is that check and no more. Whether a client should *adopt* a document whose
 * history shortened is a rule about two documents and belongs with the client; whether the one document in
 * hand is internally whole is a rule about its bytes, and a broken chain is a history somebody edited after
 * it was written. A reader that handed a verdict out over such a document would be reporting an edit.
 *
 * Six things are held apart below. A history that reproduces is accepted and reported entry by entry, so a
 * port cannot leave the member out the way the open parser leaves out a member it does not know. A first
 * entry states the digest of no entries at all, which is one published constant rather than whichever value
 * an implementation happens to hash. An entry whose stated digest is not the digest of the entries above it
 * is refused, and the refusal names the entry and both digests. A member of the three that travel together,
 * stated without the others, is refused under the rule that already refused half a pair. A digest that is not
 * sixty-four lowercase hex is refused as a digest and not as a member. And a document that names no window is
 * the document it always was, which is the row here that must never redden.
 *
 * Every expected digest is rebuilt from the keys this file seeds, never read back out of the document it is
 * checking, and every refusal is asked of the shipped client entry point `readDeploymentManifest`, because a
 * refusal a caller cannot reach is a claim about a private function.
 */

const EPOCH_ONE_OPENS = 1_700_000_000;
const ROTATION_OPENS = 1_772_000_000;
const SECOND_ROTATION_OPENS = ROTATION_OPENS + 600;

/** A row carrying the digest its caller says, including the absence a shape case needs. */
function stated(entry: Record<string, unknown>, prev: string | undefined): Record<string, unknown> {
  return { ...entry, prev };
}

const FIRST = keyEntry(RECEIPT_KEY, { epk: 1, validFrom: EPOCH_ONE_OPENS });
const SECOND = keyEntry(ROTATED_KEY, { epk: 2, validFrom: ROTATION_OPENS });
const THIRD = keyEntry(THIRD_RECEIPT_KEY, { epk: 3, validFrom: SECOND_ROTATION_OPENS });

/** The honest chain over rows in published order, computed here rather than copied from a document. */
function chainOver(...rows: Record<string, unknown>[]): string[] {
  const digests: string[] = [];
  const above: { kid: string; publicKey: string; epk: number; validFrom: number }[] = [];
  for (const row of rows) {
    digests.push(manifestPrevDigest(above));
    above.push({
      kid: String(row['kid']),
      publicKey: String(row['publicKey']),
      epk: Number(row['epk']),
      validFrom: Number(row['validFrom']),
    });
  }
  return digests;
}

function read(keys: readonly Record<string, unknown>[]) {
  return parseManifest(JSON.parse(new TextDecoder().decode(plainManifest({ keys }))));
}

/** What the shipped reader answers for a document, throwing the way the client path throws. */
async function refusalFor(keys: readonly Record<string, unknown>[]): Promise<SdkError> {
  const bytes = sealedManifest({ keys: keys as Record<string, unknown>[] });
  try {
    readDeploymentManifest(bytes, { issuers: [ISSUER], manifestKeys: pinMap(MANIFEST_KEY) });
  } catch (err) {
    if (err instanceof SdkError) return err;
    throw err;
  }
  throw new Error('the client read a manifest this case expects it to refuse');
}

describe('the chain a deployment publishes beside its history', () => {
  it('reports the digest each entry states for the entries above it, over three epochs', () => {
    const [first, second, third] = chainOver(FIRST, SECOND, THIRD);
    const parsed = read([stated(FIRST, first), stated(SECOND, second), stated(THIRD, third)]);
    expect(parsed.keys.map((one) => one.prev)).toEqual([first, second, third]);
    expect(parsed.epochs?.map((one) => one.epoch)).toEqual([1, 2, 3]);
    expect(parsed.epochs?.[0]).toEqual({
      epoch: 1,
      validFrom: EPOCH_ONE_OPENS,
      validTo: ROTATION_OPENS,
      kids: [toHex(RECEIPT_KEY.kid)],
    });
    expect(parsed.epochs?.[2]?.validTo).toBeNull();
  });

  it('accepts a history that begins at the published constant, and reports that it begins there', () => {
    const parsed = read([stated(FIRST, MANIFEST_GENESIS_PREV)]);
    expect(parsed.keys[0]?.prev).toBe(MANIFEST_GENESIS_PREV);
    expect(parsed.epochs).toEqual([
      { epoch: 1, validFrom: EPOCH_ONE_OPENS, validTo: null, kids: [toHex(RECEIPT_KEY.kid)] },
    ]);
  });

  it('refuses a second entry whose stated digest is not the digest of the first', async () => {
    const err = await refusalFor([stated(FIRST, MANIFEST_GENESIS_PREV), stated(SECOND, 'f'.repeat(64))]);
    expect(err.code).toBe('BAD_MANIFEST');
    expect(err.message).toMatch(/digest of the 1 entry above it/u);
    expect(err.message).toContain(`digested to ${chainOver(FIRST, SECOND)[1]}`);
  });

  it('refuses a first entry naming anything other than the digest of no entries', async () => {
    const err = await refusalFor([stated(FIRST, 'e'.repeat(64))]);
    expect(err.code).toBe('BAD_MANIFEST');
    expect(err.message).toMatch(/no entry above it/u);
    expect(err.message).toContain(MANIFEST_GENESIS_PREV);
  });

  it('refuses a chain that breaks past the first entry rather than reading the rows it cannot place', async () => {
    const [first, , third] = chainOver(FIRST, SECOND, THIRD);
    const err = await refusalFor([stated(FIRST, first), stated(SECOND, '0'.repeat(64)), stated(THIRD, third)]);
    expect(err.message).toContain(toHex(ROTATED_KEY.kid));
  });

  it('refuses an entry that states a digest and no epoch, under the rule that the members travel together', async () => {
    const err = await refusalFor([{ ...keyEntry(RECEIPT_KEY), prev: MANIFEST_GENESIS_PREV }]);
    expect(err.code).toBe('BAD_MANIFEST');
    expect(err.message).toMatch(/without a/u);
  });

  it('refuses an entry that names an epoch and a start and states no digest', async () => {
    const err = await refusalFor([stated(FIRST, undefined)]);
    expect(err.code).toBe('BAD_MANIFEST');
    expect(err.message).toMatch(/without a digest of the entries above it/u);
  });

  /**
   * A stated digest that is not sixty-four lowercase hex is refused as a digest, not as a missing member and not as
   * a chain break. The two refusements read alike otherwise: the same sixty-four characters with their case folded
   * *are* the honest digest, so a reader whose shape rule had fallen out would still be able to report this entry as
   * one that does not chain, and the operator would be told to look at the history when the defect is the spelling.
   */
  it('refuses a digest that is not sixty-four lowercase hex, which is the only spelling a digest has', async () => {
    const err = await refusalFor([stated(FIRST, MANIFEST_GENESIS_PREV.toUpperCase())]);
    expect(err.code).toBe('BAD_MANIFEST');
    expect(err.message).toMatch(/prev must be 64 lowercase hex characters/u);
    expect(err.message).not.toMatch(/does not chain/u);
    const short = await refusalFor([stated(FIRST, MANIFEST_GENESIS_PREV.slice(0, 63))]);
    expect(short.message).toMatch(/prev must be 64 lowercase hex characters/u);
  });

  it('reads a document that names no window exactly as a reader that predates the chain did', () => {
    const parsed = read([keyEntry(RECEIPT_KEY)]);
    expect(parsed.epochs).toBeNull();
    expect(parsed.keys).toEqual([
      { kid: toHex(RECEIPT_KEY.kid), alg: 'Ed25519', publicKey: parsed.keys[0]!.publicKey },
    ]);
    expect(parsed.keys[0]).not.toHaveProperty('prev');
  });
});
