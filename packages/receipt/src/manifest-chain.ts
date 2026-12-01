import { sha256 } from '@noble/hashes/sha2.js';
import { toHex } from './json.js';

/**
 * The digest a deployment publishes beside each `keys[]` entry of its manifest: the entries before it.
 *
 * Section 4.4 of `docs/receipt-spec.md` states what the history means. This file states how its chain is
 * computed, in one function both the writer and the reader call, because the promise a chain makes is only
 * worth what a reader can recompute from the bytes it holds. A deployment that digested something a client
 * cannot render would be publishing a verdict with no way to reach it, which is the reason this is not the
 * epoch journal's arithmetic reused: `prefixDigest` in `gateway/src/epoch-journal.ts` covers each entry's
 * `stamped` declaration as well, and the manifest serves no stamp declaration, so a manifest that carried
 * the journal's value would state a digest of members a reader has never seen.
 *
 * The rendering is `JSON.stringify` of an array of objects carrying exactly `kid`, `publicKey`, `epk`,
 * `validFrom`, in that key order, and nothing else. Three things follow from naming it that precisely, and
 * each is a refusal of a looser design.
 *
 * **The four members are the whole of what a row contributes.** `alg` is left out because the entry rule
 * already pins it to the one suite this format signs with, so a row that carried it into the digest would
 * make the chain depend on a member no reader consults. `prev` is left out because it is the position, not
 * an input to it. A member a deployment added after this one is left out for the same reason the manifest's
 * parser is open: a chain that grew when the document grew would make every older entry's digest a fault.
 *
 * **The order is the writer's, not the caller's.** Each object is built here in the order named above, so a
 * writer that assembled its row with the members in another sequence publishes the same digest as one that
 * did not. A deployment's key order is an accident of the code that renders it and no reader can be asked to
 * guess it, which is why the journal digests a rebuilt object for the same reason this does.
 *
 * **The first entry states a constant.** The digest of an empty array is one number, published as
 * `MANIFEST_GENESIS_PREV` and written out in section 4.4, so a fresh volume and a volume that has rotated
 * begin their histories from the same agreed starting text rather than from whatever a first implementation
 * hashed. It is a literal rather than a call so that a port which computes it differently is caught by the
 * vector that pins it, and not by a second copy of the same function.
 */

/** One `keys[]` entry, as far as the chain is concerned: the four members a reader is given. */
export interface ManifestChainRow {
  readonly kid: string;
  readonly publicKey: string;
  readonly epk: number;
  readonly validFrom: number;
}

/**
 * The digest of an empty history, which every manifest that names any window states beside its first entry.
 *
 * sha256 over the two characters `[]`, lowercase hex. Nothing computes this, because the value a reader
 * needs is a fact of the specification rather than of an implementation.
 */
export const MANIFEST_GENESIS_PREV = '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945';

/** The canonical text of a history: the four members of each row, in the order the format names them. */
function chainText(rows: readonly ManifestChainRow[]): string {
  return JSON.stringify(
    rows.map((row) => ({
      kid: row.kid,
      publicKey: row.publicKey,
      epk: row.epk,
      validFrom: row.validFrom,
    })),
  );
}

/** The digest of the rows before one entry, over the text a reader of the published document can rebuild. */
export function manifestPrevDigest(rows: readonly ManifestChainRow[]): string {
  return toHex(sha256(new TextEncoder().encode(chainText(rows))));
}
