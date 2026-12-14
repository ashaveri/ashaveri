import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  REDACTION_CONTENT_TYPE,
  ReceiptError,
  decodePack,
  decodeRedaction,
  packRecordDigest,
  parseHoldRecord,
  toHex,
  verifyPack,
  verifyRedaction,
  type PackItem,
  type PackVerifyOptions,
  type RedactionVerifyOptions,
  type VerifiedRedaction,
} from '@ashaveri/receipt';
import { loadPackVectors, loadRedactionVectors, type RedactionCommandAnswer, type RedactionVector } from '../src/index.js';
import { assertRowRoster, ROW_NAMING_FIELDS, spelledNumber, unionMembers } from './doc-contract.js';

/**
 * The published redaction vectors, replayed the way a port replays them: take the redaction out of the file,
 * take the pack it names out of the file beside it, hand the reader both, and compare the answer with the
 * verdict the file states. Nothing here computes an expected value from the reader. The survivor run, the two
 * chain heads, the named items and both verdict columns are data in `data/redaction-v1.json`, and the only
 * question asked of the code is whether it answers as the file says it does.
 *
 * Three more things are checked on the way, because a suite about a pair of documents is only as good as the
 * pairing. The pack each row names is required to be the document `pack-v1.json` publishes under that name, so
 * this suite redacts evidence the repository already stands behind rather than a rebuild that happens to look
 * the same. The reduced chain is recomputed *here*, by walking the pack's own links and folding
 * `packRecordDigest` over the survivors, so a construction that only this repository's writer produces shows up
 * as a disagreement rather than as a silent convention. And every accepted row is required to state two heads
 * that differ, because the sentence this container exists to make unproducible is that a pack's chain head still
 * holds after one of its records is gone.
 *
 * The client half of this reading lives in `packages/cli/test/vector-conformance.test.ts`, which drives the same
 * rows through the paths a shipped verifier takes; what is here is the format package's own reader, the one
 * every verdict in this file was witnessed with when the generator wrote it. The third verdict column, the
 * answer `ashaveri verify-handover` gives for the same pair, is checked here for the shape and the count the
 * published file states, and against a live run of the tool there.
 */

const file = loadRedactionVectors();
const packFile = loadPackVectors();
const ERRORS = '../../../packages/receipt/src/errors.ts';
const VECTORS_DOC = fileURLToPath(new URL('../../../docs/vectors.md', import.meta.url));

/**
 * The four columns the published roster declares for the pack half of a row and the `packFields` prose
 * explains. Written out rather than gathered from the roster by a prefix, because a future column opening on
 * `pack` for a reason of its own, a pack digest or a pack seal, is not one of these and would otherwise be
 * read into the comparison between the prose and the roster by its spelling alone.
 */
const PACK_COLUMNS: readonly string[] = ['packOf', 'packBase64Url', 'packByteLength', 'packEdited'];

/**
 * One prose member of the published `layout` block, read as the text it is. The block's index signature gives
 * `unknown`, and a member that vanished is a statement about the published roster with nothing left to state,
 * which this file would rather report than read as an empty list.
 */
function layoutProse(key: string): string {
  const value = file.layout[key];
  if (typeof value !== 'string') throw new Error(`redaction-v1.json has no string layout.${key} to read`);
  return value;
}

/** The Redaction bullet of `docs/vectors.md`, which is the same division written for a reader who came for prose. */
function redactionBullet(): string {
  const doc = readFileSync(VECTORS_DOC, 'utf8');
  const start = doc.indexOf('\n- **Redaction manifest.');
  if (start < 0) throw new Error('docs/vectors.md states no Redaction manifest bullet to read');
  let end = doc.length;
  for (const marker of ['\n- **', '\n## ']) {
    const found = doc.indexOf(marker, start + 5);
    if (found > 0 && found < end) end = found;
  }
  return doc.slice(start, end);
}

/** The row names a piece of prose states literally: backticked, lowercase, and built of hyphenated words. */
function namedRows(prose: string): string[] {
  return [...prose.matchAll(/`([a-z][a-z0-9]*(?:-[a-z0-9]+)+)`/gu)].map((found) => found[1]!);
}

/**
 * The field names a piece of prose states literally: backticked, opening lowercase, and carrying at least one
 * capital inside the word, which is how this file's layout prose names a column and is what keeps a path like
 * `packages/fixtures/data/pack-v1.json`, or a word like null, out of the list this compares.
 */
function namedFields(prose: string): string[] {
  return [...prose.matchAll(/`([a-z][a-z0-9]*[A-Z][A-Za-z0-9]*)`/gu)].map((found) => found[1]!);
}

/** The Redaction bullet read as one run of prose, because a sentence in it is wrapped across several lines. */
function redactionProse(): string {
  return redactionBullet().replace(/\n\s*/gu, ' ');
}

const bytes = (base64url: string): Uint8Array => new Uint8Array(Buffer.from(base64url, 'base64url'));
const fromHex = (hex: string): Uint8Array => new Uint8Array(Buffer.from(hex, 'hex'));

/**
 * One of the two counts the Redaction bullet of `docs/vectors.md` states about the published rows, read out of
 * the sentence that states it. Both were numbers written by hand that nothing derived: a suite that gained or
 * lost a row, or moved a row's `command` answer from null to an object, kept a document saying the old figure
 * until somebody noticed. So each is taken back out of the sentence and compared with the rows it counts, and a
 * sentence that does not agree with the file it speaks about fails here rather than sitting unrefused.
 */
function countStatedByTheDocument(states: RegExp, what: string): string {
  const stated = states.exec(redactionProse());
  if (stated === null) throw new Error(`the Redaction bullet of docs/vectors.md states no count of ${what}`);
  return stated[1]!;
}

/** The options a row's designation builds, beside the pack the row hands and the holds it hands. */
function optionsFor(one: RedactionVector): RedactionVerifyOptions {
  let keys: PackVerifyOptions = {};
  if (one.read.pinned !== undefined) keys = { publicKey: bytes(one.read.pinned) };
  else if (one.read.retained !== undefined) {
    const byKid = new Map((one.read.retained ?? []).map((each) => [each.kid, each.publicKeyBase64Url]));
    keys = {
      resolveKey: (kid: Uint8Array) => {
        const found = byKid.get(toHex(kid));
        return found === undefined ? undefined : bytes(found);
      },
    };
  }
  return {
    ...keys,
    packBytes: one.packBase64Url === undefined ? (undefined as unknown as Uint8Array) : bytes(one.packBase64Url),
    // The holds reach the call as the published bytes the shipped reader accepts, not as objects built here:
    // a row carrying a record the format would refuse is a fault this replay reports rather than an answer it
    // inherits, and a row carrying no column leaves the option off the call exactly as the generator did.
    ...(one.holdsBase64Url === undefined
      ? {}
      : { holds: one.holdsBase64Url.map((each) => parseHoldRecord(bytes(each))) }),
  };
}

/** What the shipped reader answers for a row, and the reading whenever it returned one. */
function read(one: RedactionVector): { verdict: string; result: VerifiedRedaction | null } {
  try {
    return { verdict: 'verify-ok', result: verifyRedaction(bytes(one.documentBase64Url), optionsFor(one)) };
  } catch (err) {
    if (err instanceof ReceiptError) return { verdict: err.code, result: null };
    throw err;
  }
}

/** What the keyless half answers for the same bytes. */
function structural(one: RedactionVector): string {
  try {
    decodeRedaction(bytes(one.documentBase64Url));
    return 'verify-ok';
  } catch (err) {
    if (err instanceof ReceiptError) return err.code;
    throw err;
  }
}

/** The pack's records in the order its links fix them, walked here rather than taken from the array. */
function walked(packBytes: Uint8Array) {
  const manifest = decodePack(packBytes).manifest;
  const visited = new Set<string>();
  const reached: PackItem[] = [];
  let cursor = manifest.chain.anchor;
  for (;;) {
    const next = manifest.items.find((one) => !visited.has(one.id) && toHex(one.prev) === toHex(cursor));
    if (next === undefined) break;
    visited.add(next.id);
    reached.push(next);
    cursor = packRecordDigest(next);
  }
  return { manifest, reached };
}

/**
 * The reduced chain, recomputed in this file from the pack's own bytes: walk the links for the order, drop the
 * named records, and fold `packRecordDigest` from the pack's anchor. This is the reading a port takes from
 * `redaction.cddl` and from section 5.2, and it is deliberately not a call to the published fold.
 */
function reducedChainFromPack(packBytes: Uint8Array, removed: readonly string[]): string {
  const { manifest, reached } = walked(packBytes);
  const dropped = new Set(removed);
  let prev = manifest.chain.anchor;
  for (const one of reached) {
    if (dropped.has(one.id)) continue;
    prev = packRecordDigest({ id: one.id, iat: one.iat, prev, receipt: one.receipt });
  }
  return toHex(prev);
}

const publishedIds = new Set(file.layout.keyMaterial.map((one) => one.kidHex));
const packRows = new Map(packFile.vectors.map((one) => [one.name, one]));
const FIRST_KEY = file.layout.keyMaterial[0]!;

describe('the redaction manifest vectors', () => {
  it('are a suite the format, its twin and its writer all still describe', () => {
    expect(file.version).toBe(1);
    expect(file.description.length).toBeGreaterThan(0);
    expect(file.layout.contentType).toBe(REDACTION_CONTENT_TYPE);
    expect(file.layout.headerLabels).toEqual({ alg: 1, typ: 3, kid: 4 });
    // Every path the file names is a file, and the format and the twin still carry the content type this suite
    // is about: a port pointed at a document that does not state the type would compare the wrong pair.
    const prose = file.layout.prose.split(' ')[0] ?? '';
    for (const path of [file.layout.format, file.layout.twin, prose]) {
      expect(
        existsSync(fileURLToPath(new URL(`../../../${path}`, import.meta.url))),
        `${path} is named by the suite and is not there`,
      ).toBe(true);
    }
    const cddl = readFileSync(fileURLToPath(new URL(`../../../${file.layout.format}`, import.meta.url)), 'utf8');
    expect(cddl).toContain(`"${REDACTION_CONTENT_TYPE}"`);
    const twin = JSON.parse(readFileSync(fileURLToPath(new URL(`../../../${file.layout.twin}`, import.meta.url)), 'utf8')) as {
      properties?: { protectedHeader?: { properties?: { typ?: { const?: unknown } } } };
    };
    expect(twin.properties?.protectedHeader?.properties?.typ?.const).toBe(REDACTION_CONTENT_TYPE);
    // The writer the file names is reachable from the package entry, which is the half that makes these bytes
    // rather than only describing them.
    for (const name of ['signRedaction', 'encodeRedactionManifest', 'sealRedaction']) {
      expect(file.layout.writer, `the suite names no ${name} as the code that made these documents`).toContain(name);
    }
    // The reader column names the two entry points and the pack reader between them, so a port is pointed at
    // the shipped pair rather than at a reimplementation of the walk.
    expect(file.layout.reader).toContain('verifyRedaction');
    expect(file.layout.reader).toContain('verifyPack');
    expect(file.layout.reader).toContain('decodeRedaction');
  });

  it('names a pack this repository already publishes, byte for byte', () => {
    for (const one of file.vectors) {
      if (one.packOf === undefined) {
        expect(one.packBase64Url, `${one.name} states no pack row and still carries pack bytes`).toBeUndefined();
        continue;
      }
      const found = packRows.get(one.packOf);
      expect(found, `${one.name} names ${one.packOf}, which pack-v1.json publishes no such document`).toBeDefined();
      if (found === undefined) continue;
      const packBytes = bytes(one.packBase64Url ?? '');
      expect(packBytes, `${one.name} pack length`).toHaveLength(one.packByteLength ?? 0);
      if (one.packEdited === undefined) {
        expect(toHex(packBytes), `${one.name} is not handed the bytes ${one.packOf} publishes`).toBe(
          toHex(bytes(found.documentBase64Url)),
        );
        continue;
      }
      // The one departure from handing over a published document is a row that says which position it moved,
      // and the two byte strings differ by those bytes and by their length alone.
      const published = bytes(found.documentBase64Url);
      expect(packBytes, `${one.name} states an edit and carries the published bytes unchanged`).not.toEqual(published);
      expect(packBytes.length, `${one.name}: the edit moved the length as well as the byte`).toBe(published.length);
      let differences = 0;
      for (let index = 0; index < published.length; index += 1) {
        if (published[index] !== packBytes[index]) differences += 1;
      }
      expect(differences, `${one.name}: ${one.packEdited} moved more than one byte`).toBe(1);
    }
    // The row that hands no pack is the one that states the refusal for it, and no other row may omit a pack.
    const lacking = file.vectors.filter((one) => one.packOf === undefined);
    expect(lacking.length, 'no row states the reader that was handed one document of the pair').toBeGreaterThanOrEqual(1);
    for (const one of lacking) {
      expect(one.verdict, `${one.name}: a row with no pack answered with something else`).toBe('REDACTION_PACK_UNAVAILABLE');
    }
  });

  it('designates only keys it publishes, and publishes keys that resolve', () => {
    for (const one of file.layout.keyMaterial) {
      const publicKey = bytes(one.publicKeyBase64Url);
      expect(toHex(sha256(publicKey)), `${one.id} kid`).toBe(one.kidHex);
      expect(one.publicKeyHex).toBe(toHex(publicKey));
      // Every kid this suite signs with is one the pack suite publishes, so these redactions speak about the
      // evidence of the same deployment rather than about a second family of the same shape.
      expect(packFile.layout.keyMaterial.map((each) => each.kidHex), `${one.kidHex} is outside the pack suite`).toContain(
        one.kidHex,
      );
    }
    for (const one of file.vectors) {
      expect(bytes(one.documentBase64Url)).toHaveLength(one.documentByteLength);
      for (const pin of one.read.retained ?? []) {
        expect(publishedIds.has(pin.kid), `${one.name} retains ${pin.kid}, which the suite publishes no key for`).toBe(true);
      }
      if (one.read.pinned !== undefined) {
        const pinned = bytes(one.read.pinned);
        expect(publishedIds.has(toHex(sha256(pinned))), `${one.name} pins a key the suite publishes no kid for`).toBe(true);
      }
    }
    // A whole sealed redaction names the kid that made its signature, and this suite publishes it, so a port can
    // reproduce a seal rather than only check one. A row refused at its header names none that resolves.
    for (const one of file.vectors) {
      const documentBytes = bytes(one.documentBase64Url);
      let kid: string;
      try {
        kid = toHex(decodeRedaction(documentBytes).header.kid);
      } catch {
        continue;
      }
      expect(publishedIds.has(kid), `${one.name} is sealed under a kid the suite does not publish`).toBe(true);
    }
  });

  it('carries no field a row is not told about and no code no registry declares', () => {
    // The published roster is the whole set of columns a row may carry, so it is held as an equality over the
    // columns the rows actually carry, in the one check every suite with a roster is wired to. A permission
    // check reads `verdictFields` as a list of allowances, which passes a row for carrying a column no
    // reviewer finds by reading the file while a port that refuses an undeclared column refuses a row the
    // suite stands behind.
    //
    // The third thing the check compares is this suite's row count, which the Redaction bullet of
    // `docs/vectors.md` states as digits: read back out of that sentence, it is the count the check has to
    // find rather than a number this file repeats beside the array it counts.
    const rowsStated = Number(
      countStatedByTheDocument(/The (\d+) rows `redaction-v1\.json` publishes are/u, 'the rows the file publishes'),
    );
    assertRowRoster(file, ROW_NAMING_FIELDS, rowsStated);
    // And the prose that says what the pack columns mean names exactly the columns the declaration now carries
    // for them, so the roster and the sentence explaining it are read against each other rather than each
    // trusted alone. The comparison is over which columns rather than the order they are listed in, because the
    // rows fix the order their own bytes appear in and nothing a port does depends on where the roster lists a
    // column. The roster side is read by the four names, so a fifth pack column has to be written here as well
    // as in the roster and in the prose before any of the three claims it exists.
    expect(
      namedFields(layoutProse('packFields')).sort(),
      'the prose that explains the pack columns and the roster do not name the same ones',
    ).toEqual(file.layout.verdictFields.filter((one) => PACK_COLUMNS.includes(one)).sort());
    const declared = new Set(unionMembers('ReceiptErrorCode', ERRORS));
    for (const one of file.vectors) {
      if (one.verdict === 'verify-ok') continue;
      expect(declared.has(one.verdict), `${one.name} answers ${one.verdict}, which no registry declares`).toBe(true);
    }
    for (const one of file.vectors) {
      if (one.structural === 'verify-ok') continue;
      expect(declared.has(one.structural), `${one.name} is structurally ${one.structural}, which no registry declares`).toBe(
        true,
      );
    }
    // The file's own roster is exactly the set its rows answer with, so a verdict that left the suite is caught
    // from both ends of one list.
    expect([...file.layout.codes].sort()).toEqual([...new Set(file.vectors.map((one) => one.verdict))].sort());
  });

  it('gives every row the verdict and the reading its file states', () => {
    const observed = file.vectors.map((one) => `${one.name}: ${read(one).verdict}`);
    expect(observed).toEqual(file.vectors.map((one) => `${one.name}: ${one.verdict}`));
    expect(file.vectors.map(structural)).toEqual(file.vectors.map((one) => one.structural));
    // The accepted rows carry more than a word, and each of those is the reader's own answer: the run that
    // remains, the head over it, and the pack's head.
    for (const one of file.vectors.filter((each) => each.verdict === 'verify-ok')) {
      const result = read(one).result;
      expect(result, one.name).not.toBeNull();
      if (result === null) continue;
      expect(result.outcome.survivors.map((each) => each.item.id), one.name).toEqual(one.survivors);
      expect(toHex(result.outcome.reduced), one.name).toBe(one.reducedHex);
      expect(toHex(result.outcome.originalHead), one.name).toBe(one.originalHeadHex);
      // The originals the pack carries are the records the survivor run is made of, each attesting the stamp
      // its record was hashed with, which is the equality the pack reader holds and this one inherits.
      for (const each of result.outcome.survivors) {
        expect(each.receipt.payload.iat, `${one.name} ${each.item.id}`).toBe(each.item.iat);
      }
    }
  });

  it('publishes the consultation\'s answer as three readings of one manifest', () => {
    // The arm that weighs a handed hold against a stated removal is reachable from this file alone, or a port
    // following the published suite cannot test the rule at all. The rows below hand one and the same
    // manifest, pack and key, and differ by the bytes handed to the `holds` option: the refusal is therefore a
    // statement about the window's edge, and the two acceptances say which side of it a removal stands on.
    const consulted = file.vectors.filter((one) => one.holdsBase64Url !== undefined);
    expect(consulted.length).toBeGreaterThanOrEqual(3);
    expect(new Set(consulted.map((one) => one.documentBase64Url)).size, 'the consultation rows hand more than one manifest').toBe(1);
    const refusal = consulted.filter((one) => one.verdict === 'HOLD_REDACTION_REFUSED');
    expect(refusal).toHaveLength(1);
    expect(refusal[0]?.holdsBase64Url).toHaveLength(1);
    // The refusal names the record it weighed, which is what a port has to find in the answer to know which
    // removal an instruction suspends; the verdict column above is the code and this is the fact beside it.
    expect(refusal[0]?.item, 'the hold refusal names no removed record').toBe('receipt-1');
    const accepted = consulted.filter((one) => one.verdict === 'verify-ok');
    expect(accepted.length).toBeGreaterThanOrEqual(2);
    // One acceptance states the call that hands an empty list, which is the option mentioned and nothing
    // weighed, and the other states an active hold whose window simply does not reach the removed stamp.
    expect(accepted.some((one) => (one.holdsBase64Url?.length ?? 1) === 0)).toBe(true);
    expect(accepted.some((one) => (one.holdsBase64Url?.length ?? 0) === 1)).toBe(true);
    // These very bytes are also answered by a row that carries no holds column at all, so the pair above is
    // about the instruction handed and not about the option having been named beside a document.
    const bare = file.vectors.find(
      (one) => one.holdsBase64Url === undefined && one.documentBase64Url === consulted[0]?.documentBase64Url,
    );
    expect(bare, 'no row answers the consultation bytes with nothing handed at all').toBeDefined();
    expect(bare?.verdict).toBe('verify-ok');
    // And a removal the hold does not reach relinks exactly the chain the untouched call reaches: the reading
    // moves no further than the refusal that did not happen.
    for (const one of accepted) {
      expect(one.survivors, `${one.name} survivor run`).toEqual(bare?.survivors);
      expect(one.reducedHex, `${one.name} reduced head`).toBe(bare?.reducedHex);
      expect(one.originalHeadHex, `${one.name} pack head`).toBe(bare?.originalHeadHex);
    }
  });

  it('recomputes the survivor chain from the pack it was handed, not from a writer', () => {
    const accepted = file.vectors.filter((one) => one.verdict === 'verify-ok');
    expect(accepted.length, 'the suite publishes too few accepted pairs').toBeGreaterThanOrEqual(8);
    for (const one of accepted) {
      const packBytes = bytes(one.packBase64Url ?? '');
      const manifest = decodeRedaction(bytes(one.documentBase64Url)).manifest;
      expect(reducedChainFromPack(packBytes, manifest.removed), `${one.name}: the reduced head is not what the pack's own bytes fold to`).toBe(
        one.reducedHex,
      );
      // The head that survives is never the head the pack signed, which is the property the whole container
      // exists to keep a reader from merging.
      expect(one.reducedHex, `${one.name}: a redaction stated the pack's own head after a removal`).not.toBe(
        one.originalHeadHex,
      );
      expect(toHex(manifest.pack), `${one.name}: the designation is not the sha256 of the pack handed`).toBe(
        toHex(sha256(packBytes)),
      );
      expect(toHex(manifest.reduced), `${one.name}: the fold did not reach the head the document carries}`).toBe(
        one.reducedHex,
      );
    }
  });

  it("publishes the run and the survivor tables the pack's own bytes reproduce", () => {
    const packBytes = bytes(packRows.get('well-formed-three-items')!.documentBase64Url);
    const { manifest, reached } = walked(packBytes);
    expect(file.layout.run.map((one) => one.id)).toEqual(reached.map((one) => one.id));
    for (const [index, row] of file.layout.run.entries()) {
      const item = reached[index]!;
      expect(row.position).toBe(index);
      expect(row.id).toBe(item.id);
      expect(row.iat).toBe(item.iat);
      expect(row.prevHex).toBe(toHex(item.prev));
      expect(row.digestHex, `${row.id} digest`).toBe(toHex(packRecordDigest(item)));
    }
    // The run closes: the first predecessor is the signed anchor and the last digest the signed head.
    expect(file.layout.run[0]!.prevHex).toBe(toHex(manifest.chain.anchor));
    expect(file.layout.run[file.layout.run.length - 1]!.digestHex).toBe(toHex(manifest.chain.head));
    expect(file.layout.run.filter((one) => one.namedForRemoval).map((one) => one.id)).toEqual(['receipt-1']);

    // The survivor table is that run with the named record dropped, and each row states both the predecessor
    // its record carries in the pack and the predecessor the reduced chain used.
    const items = new Map(manifest.items.map((one) => [one.id, one]));
    const survivors = file.layout.run.filter((one) => !one.namedForRemoval);
    expect(file.layout.records.map((one) => one.id)).toEqual(survivors.map((one) => one.id));
    for (const row of file.layout.records) {
      const item = items.get(row.id)!;
      expect(row.iat).toBe(item.iat);
      expect(row.prevInPackHex).toBe(toHex(item.prev));
      expect(row.digestHex, `${row.id} reduced digest`).toBe(
        toHex(packRecordDigest({ id: item.id, iat: item.iat, prev: fromHex(row.relinkedFromHex), receipt: item.receipt })),
      );
    }
    // The first survivor's relinking is a no-op and every later one is not, which is the difference between a
    // chain over the survivors and the pack's own run read from the middle. The last digest of this table is
    // the head the accepted row publishes.
    expect(file.layout.records[0]!.relinkedFromHex).toBe(file.layout.records[0]!.prevInPackHex);
    for (const row of file.layout.records.slice(1)) {
      expect(row.relinkedFromHex, `${row.id}: a survivor kept the predecessor of a record named gone`).not.toBe(
        row.prevInPackHex,
      );
    }
    expect(file.layout.records[file.layout.records.length - 1]!.digestHex).toBe(
      file.vectors.find((one) => one.name === 'removed-middle-record')?.reducedHex,
    );
  });

  it('states the wrong half of a pair, and the wrong construction of a chain, as separate refusals', () => {
    // Four rows refuse because of what the reader was handed rather than what the writer wrote, which is the
    // distinction a port is most likely to lose: too little, the wrong pack, and a pair that cannot both be true.
    const handed = file.vectors.filter((one) =>
      ['REDACTION_PACK_UNAVAILABLE', 'REDACTION_PACK_MISMATCH', 'REDACTION_PACK_DISAGREES'].includes(one.verdict),
    );
    expect(handed.length).toBeGreaterThanOrEqual(4);
    for (const one of handed) {
      // Each of them is whole as a document: the refusal is reached with a pack and a key in hand.
      expect(one.structural, `${one.name}: a pairing refusal answered as a manifest fault`).toBe('verify-ok');
    }
    // Three wrong constructions of the survivor chain, each one a document that reads as a chain claim, and
    // each a different position, so a port cannot pass two of them with one wrong rule.
    const chains = file.vectors.filter((one) => one.verdict === 'REDACTION_SURVIVOR_CHAIN_MISMATCH');
    expect(chains.length).toBeGreaterThanOrEqual(3);
    expect(new Set(chains.map((one) => one.edited ?? '')).size, 'the chain refusals state the same edit').toBe(chains.length);
    for (const one of chains) {
      expect(one.edited, `${one.name}: a chain refusal states no position to look at`).toBeDefined();
      expect(one.structural, `${one.name}: a chain refusal answered as a manifest fault`).toBe('verify-ok');
    }
    // The claim the format exists to make unproducible, published as a row that is refused rather than as a
    // sentence a reader is asked to trust.
    const headRestated = file.vectors.find((one) => one.name === 'claiming-the-packs-own-head-still-holds');
    expect(headRestated?.verdict).toBe('REDACTION_SURVIVOR_CHAIN_MISMATCH');
    expect(headRestated?.edited).toContain('the head the pack signs for its own run');
  });

  it('keeps a whole document refused for a pack apart from one refused for its bytes', () => {
    // The two columns are the reason this suite publishes two words per row. A row that decodes and then is
    // refused is a caller with too few keys, the wrong pack, or a signature that does not hold, and a row
    // refused by `decodeRedaction` is a manifest contradicting itself whoever signed it.
    const attributed = [
      'REDACTION_KID_MISMATCH',
      'REDACTION_UNKNOWN_KEY',
      'REDACTION_PACK_UNAVAILABLE',
      'REDACTION_PACK_MISMATCH',
      'REDACTION_PACK_DISAGREES',
      'REDACTION_ITEM_ABSENT',
      'REDACTION_SURVIVORS_EMPTY',
      'REDACTION_SURVIVOR_CHAIN_MISMATCH',
    ];
    const afterAKey = file.vectors.filter((one) => one.structural === 'verify-ok' && attributed.includes(one.verdict));
    expect(afterAKey.length).toBeGreaterThanOrEqual(8);
    const tampering = file.vectors.filter((one) => one.verdict === 'INVALID_SIGNATURE');
    expect(tampering.length).toBeGreaterThanOrEqual(2);
    for (const one of tampering) {
      expect(one.structural, `${one.name}: a signature failure answered as a document fault`).toBe('verify-ok');
    }
    const selfContradicting = file.vectors.filter((one) => one.verdict === 'REDACTION_BAD_MANIFEST');
    expect(selfContradicting.length).toBeGreaterThanOrEqual(5);
    for (const one of selfContradicting) {
      expect(one.structural, `${one.name}: a malformed manifest reached a key`).toBe('REDACTION_BAD_MANIFEST');
    }
    // A refusal that belongs to the pack keeps the pack's code, because a pack's sentence says pack, and the
    // redaction half of such a row is whole.
    const packCodes = file.vectors.filter((one) => one.verdict.startsWith('PACK_'));
    expect(packCodes.length, 'no row inherits a refusal from the pack it names').toBeGreaterThanOrEqual(2);
    for (const one of packCodes) {
      expect(one.structural, `${one.name}: a pack refusal answered as a redaction fault`).toBe('verify-ok');
    }
  });

  it('states what the command answers for every row, and for seven rows something else', () => {
    // The two verdict columns are the library answering. `ashaveri verify-handover` is a second reader of the
    // same pair, and the fact that it sometimes reaches the same fault one step earlier was readable only from
    // a TypeScript test until it became a member of every row: a port that never runs this repository's code
    // can now see, out of this file, which rows to expect a different word for and which exit beside it. The
    // claim that a `null` really is the verdict column replayed is settled row by row against a live run in
    // `packages/cli/test/verify-handover.test.ts`, which reads its expectations out of this member.
    for (const one of file.vectors) {
      expect(Object.hasOwn(one, 'command'), `${one.name} carries no command member at all`).toBe(true);
    }
    const diverging = file.vectors.filter(
      (one): one is RedactionVector & { command: RedactionCommandAnswer } => one.command !== null,
    );
    // How many rows carry an object is stated in words by the Redaction bullet of `docs/vectors.md`, so the word
    // is read back out of that sentence and compared with the rows rather than written out beside them: the
    // count of rows itself belongs to the roster case, which takes it from the same document. The count opens
    // its sentence, so the word is read with whichever letter is capital there.
    expect(
      spelledNumber(
        countStatedByTheDocument(/([A-Za-z]+) rows carry an object instead/u, 'the rows carrying a command object'),
      ),
      'the document counts a different number of rows carrying a command object than the rows do',
    ).toBe(diverging.length);
    // A row carrying an object states an answer that is not its `verdict`: an exception that repeated the
    // library's word would be a note that outlived the divergence, and an exit of 0 beside a refusal, or of 2
    // beside anything but a refused call, would be a run this tool does not produce. A null states the verdict
    // replayed with the default exit, which is a claim about a live run and is settled one in
    // `packages/cli/test/verify-handover.test.ts`; what the split owes this file is only that it is a split and
    // not a drift, and that is what the count above and the member every row carries say.
    for (const one of diverging) {
      expect(one.command.code, `${one.name} states a command answer that repeats its verdict`).not.toBe(one.verdict);
      expect([0, 1, 2], `${one.name} states an exit no run of this tool leaves`).toContain(one.command.exit);
      expect(one.command.exit === 0, `${one.name}: an accepted run beside a refusal, or the reverse`).toBe(one.verdict === 'verify-ok');
      expect(one.command.exit === 2, `${one.name}: only a refused call exits 2`).toBe(one.command.code === 'usage');
    }
    // Every word an object names is one this repository already declares, so a port learns no code out here that it
    // did not have to learn anyway. The one exception is stated in the published prose, in `commandMeaning` and in
    // the Redaction bullet of `docs/vectors.md`: `usage` is the name this tool gives the exit a refused call
    // leaves, and not a member of any `*ErrorCode` union that `docs/error-codes.md` lists. Read as a set rather
    // than as a per-row allowance, it stays the single exception it is published as, because a second undeclared
    // word would be a contract a port could only guess at.
    const declared = new Set(unionMembers('ReceiptErrorCode', ERRORS));
    const undeclared = [...new Set(diverging.map((one) => one.command.code).filter((code) => !declared.has(code)))];
    expect(undeclared, 'a command answer names a word no registry declares, and only a refused call is undeclared').toEqual(['usage']);
    // The roster of diverging rows is stated three times now: in the rows themselves, in this file's prose, and in
    // the document a reader who came for prose reads. Each prose copy is read with one regex, the shape a row name
    // has, so a roster that gained, lost or swapped a name reports itself by naming what was found in it.
    const roster = diverging.map((one) => one.name).sort();
    expect(namedRows(layoutProse('commandMeaning')).sort(), '`commandMeaning` names a roster the published rows do not carry').toEqual(roster);
    expect(namedRows(redactionBullet()).sort(), 'the Redaction bullet of docs/vectors.md names a roster the published rows do not carry').toEqual(roster);
  });

  it('reaches every code the format registry declares for this container', () => {
    // The scope is every declared code whose own name speaks about a redaction, which is wider than the one
    // prefix and no wider than the reader that raises them. `verifyRedaction` consults the holds its caller
    // hands and answers with a code named for the instruction that suspends the removal, so a sweep on
    // `REDACTION_` cannot see it and a port replaying this file could never be told to reach it. The two
    // assertions under the sweep keep the widening honest: the codes the other doors answer stay outside this
    // container's rows, so the scope grew by the arm that belongs here and not by whatever else is named.
    const declared = unionMembers('ReceiptErrorCode', ERRORS).filter((code) => code.includes('REDACTION_'));
    expect(declared.length).toBeGreaterThanOrEqual(14);
    expect(declared).toContain('HOLD_REDACTION_REFUSED');
    const reached = new Set([...file.vectors.map((one) => one.verdict), ...file.vectors.map((one) => one.structural)]);
    for (const code of declared) {
      expect(reached.has(code), `${code} is declared and no published row reaches it`).toBe(true);
    }
    for (const code of ['HOLD_ERASURE_REFUSED', 'HOLD_RECORD_BAD_DOCUMENT', 'HOLD_RECORD_UNSUPPORTED_VERSION']) {
      expect(reached.has(code), `a published redaction row answered ${code}, which a different door owns`).toBe(false);
    }
  });

  it('refuses a redaction document at the pack reader it is handed to', () => {
    // The pair that keeps the containers apart, published from this file. One key signs both documents and
    // either verifies under it, so the only thing that tells a reader which claim it is holding is the type.
    expect(file.crossReading.cases.length).toBeGreaterThanOrEqual(1);
    for (const one of file.crossReading.cases) {
      const documentBytes = bytes(one.documentBase64Url);
      expect(one.expected, `${one.name}: the pack reader accepted a redaction`).not.toBe('verify-ok');
      // The stated answer is the pack reader's own, witnessed here rather than copied.
      let observed = 'verify-ok';
      try {
        verifyPack(documentBytes, { publicKey: bytes(FIRST_KEY.publicKeyBase64Url) });
      } catch (err) {
        observed = err instanceof ReceiptError ? err.code : 'uncoded';
      }
      expect(observed, one.name).toBe(one.expected);
      // And the document is a whole redaction sealed by a key this suite publishes, so the refusal is about
      // which container it is and not about these bytes being broken.
      expect(toHex(decodeRedaction(documentBytes).header.kid), `${one.name} is not sealed by a published key`).toBe(
        FIRST_KEY.kidHex,
      );
    }
  });
});
