import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { MANIFEST_GENESIS_PREV, manifestPrevDigest, type ManifestChainRow } from '../src/index.js';

/**
 * The digest a deployment publishes beside each `keys[]` entry: the entries before it, rendered the way a
 * reader can render them too.
 *
 * Two properties carry the whole mechanism, and each is held apart from the other. The *text* is the
 * promise: an array of objects carrying exactly `kid`, `publicKey`, `epk`, `validFrom` in that key order,
 * compact, because a digest over a rendering nobody else can reproduce proves nothing about a document.
 * The *prefix* is the position: entry three digests entries one and two, so a reader walks the published
 * order and checks each row against the rows above it rather than against a head the document cannot show.
 *
 * Every expected value below is a literal or a `node:crypto` digest of a text spelled out in this file, so
 * no case asks what the hashing under test says about bytes by asking what it said about other bytes.
 */

function sha256HexOf(text: string): string {
  return createHash('sha256').update(new TextEncoder().encode(text)).digest('hex');
}

const ROW_A: ManifestChainRow = {
  kid: 'a'.repeat(64),
  publicKey: 'A'.repeat(43),
  epk: 1,
  validFrom: 1_700_000_000,
};
const ROW_B: ManifestChainRow = {
  kid: 'b'.repeat(64),
  publicKey: 'B'.repeat(43),
  epk: 2,
  validFrom: 1_772_000_000,
};
const ROW_C: ManifestChainRow = {
  kid: 'c'.repeat(64),
  publicKey: 'C'.repeat(43),
  epk: 3,
  validFrom: 1_772_000_600,
};

describe('the chain a deployment publishes in its manifest', () => {
  it('names the digest of no entries at all as one constant, so no two implementations begin apart', () => {
    expect(MANIFEST_GENESIS_PREV).toMatch(/^[0-9a-f]{64}$/u);
    expect(MANIFEST_GENESIS_PREV).toBe(sha256HexOf('[]'));
    expect(manifestPrevDigest([])).toBe(MANIFEST_GENESIS_PREV);
  });

  it('digests one entry over exactly the four members, in the published key order', () => {
    expect(manifestPrevDigest([ROW_A])).toBe(
      sha256HexOf(`[{"kid":"${'a'.repeat(64)}","publicKey":"${'A'.repeat(43)}","epk":1,"validFrom":1700000000}]`),
    );
    expect(manifestPrevDigest([ROW_A, ROW_B])).toBe(
      sha256HexOf(
        `[{"kid":"${'a'.repeat(64)}","publicKey":"${'A'.repeat(43)}","epk":1,"validFrom":1700000000},` +
          `{"kid":"${'b'.repeat(64)}","publicKey":"${'B'.repeat(43)}","epk":2,"validFrom":1772000000}]`,
      ),
    );
  });

  it('orders the rendering by the members named, not by the order a caller happened to write them in', () => {
    const scrambled = { validFrom: ROW_A.validFrom, epk: ROW_A.epk, publicKey: ROW_A.publicKey, kid: ROW_A.kid };
    expect(manifestPrevDigest([scrambled])).toBe(manifestPrevDigest([ROW_A]));
  });

  it('leaves out the members a reader cannot be asked to hold, and takes nothing else from a row', () => {
    const wider = { ...ROW_A, alg: 'Ed25519', prev: 'f'.repeat(64), note: 'a member no version names' };
    expect(manifestPrevDigest([wider])).toBe(manifestPrevDigest([ROW_A]));
  });

  it('is the prefix and not the row: every position of a history digests something apart', () => {
    const first = manifestPrevDigest([]);
    const second = manifestPrevDigest([ROW_A]);
    const third = manifestPrevDigest([ROW_A, ROW_B]);
    expect(new Set([first, second, third]).size).toBe(3);
    expect(manifestPrevDigest([ROW_B, ROW_A])).not.toBe(third);
    expect(manifestPrevDigest([ROW_A, ROW_B, ROW_C])).not.toBe(third);
  });

  it('answers lowercase hex for a history of any length', () => {
    for (const rows of [[ROW_A], [ROW_A, ROW_B], [ROW_A, ROW_B, ROW_C]]) {
      expect(manifestPrevDigest(rows)).toMatch(/^[0-9a-f]{64}$/u);
    }
  });
});
