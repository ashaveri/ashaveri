import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  DEPLOYMENT_MANIFEST_CONTENT_TYPE,
  ReceiptError,
  decodeSealedDeploymentManifest,
  isSealedDeploymentManifest,
  toHex,
  verifySealedDeploymentManifest,
} from '@ashaveri/receipt';
import { MANIFEST_SIGNER_ROLE, loadSealedManifestVectors } from '../src/index.js';
import { assertRowRoster, ROW_NAMING_FIELDS, unionMembers } from './doc-contract.js';

/** One entry of a published manifest's `keys`, read as text so the digest below is over what a port holds. */
type PublishedKey = {
  kid?: string;
  publicKey?: string;
  epk?: number;
  validFrom?: number;
  prev?: string;
  [member: string]: unknown;
};

/**
 * The published sealed-manifest suite, read back against the artifacts it names.
 *
 * `data/manifest-v1.json` states where its format lives, which registries its answers come from, and what
 * each of its two verdict columns means. Every one of those is a copy of a fact held elsewhere, so this
 * reads the originals rather than restating them: the CDDL and its JSON twin are opened to check they
 * still carry the content type the suite is about, and the two error unions are read out of the source
 * that declares them to check that no row answers with a word nothing defines.
 *
 * The envelope column is checked here because the envelope reader is reachable from this package, and the
 * client column is not, because the three-state reading of a manifest has its replay in another package
 * rather than because it is out of reach: `@ashaveri/sdk` is a devDependency here and
 * `scripts/capture-vectors.ts` reaches it from a script, so `readDeploymentManifest` is callable in this
 * package and deliberately is not called. That half is driven through the shipped client path in
 * `packages/cli/test/vector-conformance.test.ts`, which replays every row of this file and the epoch claims
 * beside them. What is checked below is therefore the file's own consistency and the layer beneath the
 * client, and the two together are why a row cannot state one answer in one column and a different fact in
 * the other without a gate noticing.
 *
 * One row is a pairing rather than a fault. It states the deployment the published receipt family was
 * issued by, and that claim is weighed below against `data/receipts/receipt-buffered-v1.json` and
 * `data/keys/receipt-key-v1.json`, because a row that says two of this package's own artifacts describe
 * one deployment is a claim about those artifacts and not about this suite.
 */

const file = loadSealedManifestVectors();
const RECEIPT_ERRORS = '../../../packages/receipt/src/errors.ts';
const SDK_ERRORS = '../../../packages/sdk/src/errors.ts';

const bytes = (base64url: string): Uint8Array => new Uint8Array(Buffer.from(base64url, 'base64url'));

/** What the envelope reader answers for a row, under the published key its own header names. */
function envelopeAnswer(documentBase64Url: string): string {
  const documentBytes = bytes(documentBase64Url);
  if (!isSealedDeploymentManifest(documentBytes)) return 'not-sealed';
  try {
    const seal = decodeSealedDeploymentManifest(documentBytes);
    const published = file.layout.keyMaterial.find((one) => one.kidHex === toHex(seal.header.kid));
    if (published === undefined) return 'kid-outside-the-material-this-suite-publishes';
    verifySealedDeploymentManifest(documentBytes, bytes(published.publicKeyBase64Url));
    return 'verify-ok';
  } catch (err) {
    if (err instanceof ReceiptError) return err.code;
    throw err;
  }
}

const designatedIds = new Set(file.vectors.flatMap((one) => one.read.designates.map((pin) => pin.kid)));
const publishedIds = new Set(file.layout.keyMaterial.map((one) => one.kidHex));

describe('the sealed deployment manifest vectors', () => {
  it('are a suite the format and its twin both still describe', () => {
    expect(file.version).toBe(1);
    expect(file.description.length).toBeGreaterThan(0);
    expect(file.layout.contentType).toBe(DEPLOYMENT_MANIFEST_CONTENT_TYPE);
    expect(file.layout.headerLabels).toEqual({ alg: 1, typ: 3, kid: 4 });
    // The prose field names a file and the section of it this suite states, so the file part is what a
    // reader can go and find.
    const named = [file.layout.format, file.layout.twin, file.layout.prose.split(' ')[0] ?? ''];
    for (const path of named) {
      expect(existsSync(fileURLToPath(new URL(`../../../${path}`, import.meta.url))), `${path} is named by the suite and is not there`).toBe(
        true,
      );
    }
    // The content type is the one field that separates this container from the two beside it, so a suite
    // that named a CDDL that does not carry it would be pointing a port at the wrong file.
    const cddl = readFileSync(fileURLToPath(new URL(`../../../${file.layout.format}`, import.meta.url)), 'utf8');
    expect(cddl).toContain(`"${DEPLOYMENT_MANIFEST_CONTENT_TYPE}"`);
    const twin = JSON.parse(readFileSync(fileURLToPath(new URL(`../../../${file.layout.twin}`, import.meta.url)), 'utf8')) as {
      properties?: { protectedHeader?: { properties?: { typ?: { const?: unknown } } } };
    };
    expect(twin.properties?.protectedHeader?.properties?.typ?.const).toBe(DEPLOYMENT_MANIFEST_CONTENT_TYPE);
  });

  it('answers the envelope column it publishes, read back through the format package', () => {
    const observed = file.vectors.map((one) => `${one.name}: ${envelopeAnswer(one.documentBase64Url)}`);
    expect(observed).toEqual(file.vectors.map((one) => `${one.name}: ${one.seal}`));
  });

  it('names a designated key and a header kid only from the material it publishes', () => {
    for (const one of file.vectors) {
      expect(bytes(one.documentBase64Url)).toHaveLength(one.documentByteLength);
      for (const pin of one.read.designates) {
        expect(publishedIds.has(pin.kid), `${one.name} designates ${pin.kid}, which the suite publishes no key for`).toBe(
          true,
        );
      }
    }
    // Every signing key of a sealed row is also material a reader can find, which is what lets a port
    // reproduce a seal rather than only check one.
    for (const one of file.vectors) {
      if (!isSealedDeploymentManifest(bytes(one.documentBase64Url))) continue;
      let answer: string;
      try {
        answer = toHex(decodeSealedDeploymentManifest(bytes(one.documentBase64Url)).header.kid);
      } catch (err) {
        if (!(err instanceof ReceiptError)) throw err;
        continue;
      }
      expect(publishedIds.has(answer), `${one.name} is sealed under a kid the suite does not publish`).toBe(true);
    }
    expect(designatedIds.size).toBeGreaterThan(0);
  });

  it('carries no field a row is not told about and no code no registry declares', () => {
    // The roster is the whole set of columns a row may carry, so it is held as an equality over the columns the
    // rows actually carry, in the one check every suite with a published roster is wired to. A permission check
    // read `verdictFields` as a list of allowances, which cannot see a column a row carries and the file never
    // declared, and this suite publishes no naming list of its own, so the shared naming columns are handed in.
    assertRowRoster(file, ROW_NAMING_FIELDS);
    // `authentication` is a column of its own shape rather than a set of row columns, and it arrives only where
    // the client path had something to report about a key, so its members are compared per row that carries it.
    for (const one of file.vectors) {
      if (one.authentication === undefined) continue;
      expect(Object.keys(one.authentication).sort()).toEqual([...file.layout.authenticationFields].sort());
    }
    const declared = new Set([
      ...unionMembers('ReceiptErrorCode', RECEIPT_ERRORS),
      ...unionMembers('SdkErrorCode', SDK_ERRORS),
    ]);
    for (const one of file.vectors) {
      if (one.verdict === 'verify-ok') continue;
      expect(declared.has(one.verdict), `${one.name} answers ${one.verdict}, which no registry declares`).toBe(true);
    }
    // And the file's own roster is exactly the set its rows answer with, so a verdict that left the suite
    // is caught from both ends of the same list.
    expect([...file.layout.codes].sort()).toEqual(
      [...new Set(file.vectors.map((one) => one.verdict))].sort(),
    );
  });

  it('separates the two columns where a seal holds and the client still refuses', () => {
    // The pair is the substance of the suite: a document that verifies under a key nobody designated, and
    // a pin that disagrees with the id beside it, are different deployments with different fixes, and both
    // leave the envelope intact.
    const designation = new Set(['MANIFEST_NOT_AUTHENTICATED', 'MANIFEST_KEY_NOT_PINNED']);
    const designationRefusals = file.vectors.filter((one) => one.seal === 'verify-ok' && designation.has(one.verdict));
    expect(designationRefusals.length).toBeGreaterThanOrEqual(2);
    const tampering = file.vectors.filter((one) => one.seal === 'INVALID_SIGNATURE');
    expect(tampering.length).toBeGreaterThanOrEqual(2);
    for (const one of tampering) {
      expect(one.verdict, `${one.name} is a seal failure the client reports as something else`).toBe(
        'MANIFEST_SIGNATURE_INVALID',
      );
    }
    const accepted = file.vectors.filter((one) => one.verdict === 'verify-ok');
    expect(accepted.length).toBeGreaterThanOrEqual(6);
    // Three states, and each of them is accepted rather than refused.
    expect(
      [...new Set(accepted.map((one) => `${String(one.authentication?.sealed)}/${String(one.authentication?.authenticated)}`))].sort(),
    ).toEqual(['false/false', 'true/false', 'true/true']);
  });

  it('keeps the rotation history and the open parser in the rows that turn on them', () => {
    const windows = file.vectors.find((one) => one.name === 'rotation-history-retaining-a-superseded-key');
    expect(windows).toBeDefined();
    const parsed = windows?.parsed as { epochs: { epoch: number; validTo: number | null }[] } | undefined;
    expect(parsed?.epochs.map((entry) => [entry.epoch, entry.validTo])).toEqual([
      [1, 1_772_000_000],
      [2, null],
    ]);
    // A window's end is the successor's start and the highest epoch has no published end, which is the
    // only way a retained key cannot sign fresh traffic and read as a record from before the rotation.
    expect(windows?.claims?.some((row) => row.ok === true && row.superseded === true)).toBe(true);
    expect(windows?.claims?.some((row) => row.code === 'MANIFEST_EPOCH_DISAGREES')).toBe(true);
    const open = file.vectors.find((one) => one.name === 'document-member-unknown-to-version-one');
    expect(open?.dropped?.length).toBeGreaterThan(0);
    expect(open?.verdict).toBe('verify-ok');
  });

  it('chains every published history from the rows alone, hashed outside this repository', () => {
    /**
     * The re-derivation a port owes its own implementation.
     *
     * Every `prev` in this file was written by `manifestPrevDigest` in `@ashaveri/receipt`, so checking the
     * published digests against that function would be asking the writer to witness its own arithmetic. This
     * rebuilds each one from the rendering the layout states, over the rows the row publishes, with Node's own
     * hasher, and nothing imported: an agreement here is an agreement between two implementations of the
     * sentence, which is the only thing a chain of digests is worth.
     */
    const render = (rows: readonly PublishedKey[]): string =>
      JSON.stringify(rows.map((row) => Object.fromEntries(file.layout.chainMembers.map((member) => [member, row[member]]))));
    const digest = (rows: readonly PublishedKey[]): string =>
      createHash('sha256').update(render(rows), 'utf8').digest('hex');

    const declared = file.vectors.filter((one) => one.parsed !== undefined);
    let chainsRead = 0;
    for (const one of declared) {
      const keys = (one.parsed as { keys?: PublishedKey[] } | undefined)?.keys ?? [];
      const history = keys.filter((row) => typeof row['epk'] === 'number' && typeof row['validFrom'] === 'number');
      // A row that names no epoch states no digest either, and a document that mixes the two shapes never
      // reaches a reading, so an accepted row's parsed keys are all one shape or the other.
      if (history.length === 0) {
        expect(keys.every((row) => row['prev'] === undefined), `${one.name} digests entries that name no epoch`).toBe(true);
        continue;
      }
      expect(history.length, `${one.name} states a digest beside an entry that names no epoch`).toBe(keys.length);
      chainsRead += 1;
      const above: PublishedKey[] = [];
      for (const row of history) {
        const expected = above.length === 0 ? file.layout.genesisPrev : digest(above);
        expect(row['prev'], `${one.name} digests ${String(above.length)} rows above an entry stating ${String(row['prev'])}`).toBe(expected);
        above.push(row);
      }
    }
    // The suite's whole reason for carrying a chain is that at least one published history has more than one
    // entry to walk, so a regeneration that lost them all would leave this cell weighing nothing.
    expect(chainsRead).toBeGreaterThanOrEqual(2);
  });

  it('names the chain, its rendering and its constant in all three places one rule is stated', () => {
    /**
     * The guard the brief's "all three move together" leaves behind.
     *
     * `manifest.cddl`, its JSON twin and section 4.4 of the specification state one rule in three documents,
     * and two of the three are prose no code reads. A port that follows the prose rather than the parser
     * inherits whatever the prose forgot to say, so each site is held here to name the member, to name the
     * four members the rendering carries in the order the layout states them, and to state the constant the
     * vectors pin. This is the check that turns "the three sites moved" from an assertion in a commit note
     * into a gate.
     */
    const section = (markdown: string, heading: string): string => {
      const lines = markdown.split('\n');
      const start = lines.indexOf(heading);
      if (start < 0) throw new Error(`${heading} is not a heading in the document`);
      const rest = lines.slice(start + 1);
      const end = rest.findIndex((line) => line.startsWith('### '));
      return (end < 0 ? rest : rest.slice(0, end)).join('\n');
    };
    const read = (path: string): string => readFileSync(fileURLToPath(new URL(`../../../${path}`, import.meta.url)), 'utf8');
    const sites: Record<string, string> = {
      [file.layout.format]: read(file.layout.format),
      [file.layout.twin]: read(file.layout.twin),
      'docs/receipt-spec.md section 4.4': section(read('docs/receipt-spec.md'), '### 4.4 Deployment manifest'),
    };
    const members = file.layout.chainMembers;
    // The four members, in the order the rendering fixes them, with whatever punctuation and whichever
    // "and" a site's prose happens to use between them. Matching the sequence rather than a sentence is the
    // point: a site that swaps two members states a different digest, and prose that only says "the four
    // members" says nothing a port can act on.
    const sequence = new RegExp(
      members.map((member) => member.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')).join('[^A-Za-z0-9]{1,6}(?:and[^A-Za-z0-9]{1,6})?'),
      'u',
    );
    for (const [name, text] of Object.entries(sites)) {
      expect(text, `${name} states no \`prev\` member`).toContain('prev');
      expect(text, `${name} names no rendering for the digest above an entry`).toContain('JSON.stringify');
      expect(text, `${name} does not render the members in the order the layout states: ${members.join(', ')}`).toMatch(sequence);
    }
    // The constant is one number, and every site that lets a history begin states the same one the layout
    // publishes, so an implementation reading any of the three begins where the vectors say it does.
    expect(file.layout.genesisPrev).toBe(createHash('sha256').update('[]', 'utf8').digest('hex'));
    expect(file.layout.genesisRendering).toContain('[]');
    for (const [name, text] of Object.entries(sites)) {
      expect(text, `${name} states no genesis digest for the first entry of a history`).toContain(file.layout.genesisPrev);
    }
  });

  /**
   * The row published so that a receipt of this package can be met with a manifest of this package.
   *
   * Its deployment members are read out of the receipt file it pairs with and its key out of the key file,
   * which is what the row claims about itself, so the claim is weighed here against those files rather than
   * against figures copied into this test. The seal and the listing are two duties and this row holds them
   * apart like every other row of the family: the document is sealed under the published material whose
   * stated role is signing the manifests a reader designates, and it lists the key the receipt was signed
   * by, because a row that sealed under a key it also lists would answer `verify-ok` at every step a reader
   * takes while making one key sign both a deployment's receipts and the record that retires them. The mock
   * rows are held to be a different deployment in the same breath: a reader who brings a published receipt
   * to one of them meets a refusal, and that refusal is a fact about two deployments rather than a defect
   * in the pairing.
   */
  it('publishes one row that pairs with the receipt family this package ships', () => {
    const paired = file.vectors.find((one) => one.name === 'paired-with-the-published-receipt-family');
    expect(paired, 'this suite publishes no row paired with the published receipts').toBeDefined();
    const receipt = JSON.parse(
      readFileSync(fileURLToPath(new URL('../data/receipts/receipt-buffered-v1.json', import.meta.url)), 'utf8'),
    ) as PublishedReceipt;
    const keyFile = JSON.parse(
      readFileSync(fileURLToPath(new URL('../data/keys/receipt-key-v1.json', import.meta.url)), 'utf8'),
    ) as { kid: string; publicKey: string };
    const statedPublic = Buffer.from(keyFile.publicKey, 'hex').toString('base64url');
    const document = paired?.parsed as PairedDocument | undefined;
    expect(document).toBeDefined();
    expect(document?.iss).toBe(receipt.payload.iss);
    expect(document?.ins).toBe(receipt.payload.ins);
    expect(document?.epk).toBe(receipt.payload.epk);
    expect(document?.meas).toEqual(receipt.payload.meas);
    expect(document?.keys).toEqual([{ kid: receipt.protectedHeader.kid, alg: 'Ed25519', publicKey: statedPublic }]);
    expect(document?.models).toEqual([{ id: receipt.payload.mdl, wts: receipt.payload.wts }]);
    expect(document?.epochs).toBeNull();
    // The seal names one key and the document lists another: the header's kid resolves to the published
    // material whose role is manifest signing, and that id is not the receipt key the `keys[]` entry carries.
    const sealKid = toHex(decodeSealedDeploymentManifest(bytes(paired?.documentBase64Url ?? '')).header.kid);
    expect(
      sealKid,
      'the paired row seals under the receipt key its own keys[] lists, so one key holds both roles layout.keyNote keeps apart',
    ).not.toBe(receipt.protectedHeader.kid);
    const sealMaterial = file.layout.keyMaterial.find((one) => one.kidHex === sealKid);
    expect(sealMaterial?.role, `${sealKid} seals the paired row and publishes no manifest signing role`).toBe(
      MANIFEST_SIGNER_ROLE,
    );
    expect(paired?.read.designates).toEqual([{ kid: sealKid, publicKeyBase64Url: sealMaterial?.publicKeyBase64Url }]);
    expect(paired?.authentication?.kid).toBe(sealKid);
    expect(paired?.verdict).toBe('verify-ok');
    expect(paired?.seal).toBe('verify-ok');
    // The receipt's own epoch claim, and the two a reader must not confuse with it.
    expect(paired?.claims?.[0]).toEqual({
      claim: { kid: receipt.protectedHeader.kid, epoch: receipt.payload.epk, issuedAt: receipt.payload.iat },
      ok: true,
      basis: 'current-epoch',
      superseded: false,
      validFrom: null,
      validTo: null,
    });
    expect(paired?.claims?.map((row) => row.code)).toEqual([
      undefined,
      'MANIFEST_EPOCH_DISAGREES',
      'MANIFEST_EPOCH_UNDECLARED',
    ]);
    // And the family this suite began with is another deployment, so the pairing is one row and not the file.
    const mock = file.vectors.find((one) => one.name === 'sealed-under-designated-key');
    const mockDocument = mock?.parsed as PairedDocument | undefined;
    expect(mockDocument?.iss).not.toBe(receipt.payload.iss);
    expect(mockDocument?.models).not.toEqual(document?.models);
    expect(mock?.verdict).toBe('verify-ok');
  });
});

/** The receipt file this suite's paired row is assembled from, as that file states it. */
interface PublishedReceipt {
  protectedHeader: { kid: string };
  payload: {
    iss: string;
    ins: string;
    iat: number;
    epk: number;
    mdl: string;
    wts: string;
    meas: { tee: string; m: string };
  };
}

/** The parsed document of a row, in the shape a pairing is read out of. */
interface PairedDocument {
  iss: string;
  ins: string;
  epk: number;
  keys: { kid: string; alg: string; publicKey: string }[];
  epochs: unknown;
  models: { id: string; wts: string }[];
  meas: { tee: string; m: string };
}
