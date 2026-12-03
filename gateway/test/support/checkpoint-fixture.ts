import { createPrivateKey } from 'node:crypto';
import {
  hashRequest,
  issueReceipt,
  manifestPrevDigest,
  sealDeploymentManifest,
  signingKeyFromSeed,
  toBase64Url,
  toHex,
  type ManifestChainRow,
  type ReceiptPayloadV1,
} from '@ashaveri/receipt';
import { pinPublicKeyOfRaw, type BootCapture, type PinKeyPair } from './checkpoint-pin.js';

// Shared synthetic issuers make self-pin tests exercise actual receipt signatures.
const signingKey = (label: string) => signingKeyFromSeed(hashRequest(Buffer.from(`checkpoint-fixture:${label}`)));
export const fixtureIssuer = signingKey('issuer');
export const fixtureSuccessor = signingKey('successor');
export const fixtureSeal = signingKey('manifest');
export const fixtureManifestKeys = { [toHex(fixtureSeal.kid)]: toBase64Url(fixtureSeal.publicKey) };

export const fixtureIssuerPin: PinKeyPair = {
  keyId: toHex(fixtureIssuer.kid),
  publicKey: pinPublicKeyOfRaw(toBase64Url(fixtureIssuer.publicKey)),
  privateKey: createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), fixtureIssuer.privateKey]),
    format: 'der', type: 'pkcs8',
  }).export({ format: 'pem', type: 'pkcs8' }).toString(),
};

export function fixtureCapture(options: {
  boot?: string;
  later?: boolean;
  unsigned?: boolean;
  windowless?: boolean;
  document?: (value: Record<string, unknown>) => void;
  payload?: Partial<ReceiptPayloadV1>;
} = {}): BootCapture {
  const later = options.later === true;
  const key = later ? fixtureSuccessor : fixtureIssuer;
  const iat = later ? 200 : 100;
  const digest = hashRequest(Buffer.from('checkpoint-fixture'));
  const payload: ReceiptPayloadV1 = {
    v: 1, iss: 'fixture-issuer', ins: 'repeated-instance', epk: later ? 1 : 0, iat,
    nce: new Uint8Array(16), req: digest, res: digest, mdl: 'fixture-model', wts: digest,
    meas: { tee: 'software', m: digest },
    att: { d: digest, ts: iat, url: 'mock://fixture' }, tok: { p: 1, c: 1 },
    mk: { sch: 'none', d: hashRequest(new Uint8Array()) },
    sd: { name: 'fixture clock', uncertaintySeconds: null },
    cva: {
      collateral: { presence: 'not-taken-in', reason: 'synthetic fixture' },
      validity: { presence: 'not-taken-in', reason: 'synthetic fixture' },
    },
    itm: [{ t: iat, d: digest }],
    ...options.payload,
  };
  const keys = (later ? [fixtureIssuer, fixtureSuccessor] : [fixtureIssuer]).map((each, epoch) => ({
    kid: toHex(each.kid), alg: 'Ed25519', publicKey: toBase64Url(each.publicKey),
    ...(options.windowless === true ? {} : { epk: epoch, validFrom: epoch === 0 ? 50 : 150 }),
  }));
  const document: Record<string, unknown> = {
    v: 1, iss: payload.iss, ins: payload.ins, epk: later ? 1 : 0,
    keys, models: [], meas: { tee: 'software', m: toHex(digest) },
  };
  options.document?.(document);
  chainPublishedKeys(document);
  const json = Buffer.from(JSON.stringify(document));
  return {
    boot: options.boot ?? (later ? 'fixture-boot-2' : 'fixture-boot-1'),
    manifest: options.unsigned === true ? json : sealDeploymentManifest(json, fixtureSeal),
    receipts: [{ id: later ? 'fixture-receipt-2' : 'fixture-receipt-1', bytes: issueReceipt(payload, key) }],
  };
}

/**
 * The digest each declared entry owes the entries above it, filled over whatever the case left in the document.
 *
 * A deployment publishes this member as it maps its journal, so a fixture that named epochs and no digests was
 * writing a document no deployment serves, which the reader now refuses. It is filled last, after the case has
 * moved what it meant to move, because each of those cases is about some other member: a key whose id does not
 * resolve, an array with one row cut out. Re-chaining over the rows a case left keeps the refusal the case asked
 * for and stops the chain being the reason a drill saw one.
 */
function chainPublishedKeys(document: Record<string, unknown>): void {
  const rows = document['keys'];
  if (!Array.isArray(rows)) return;
  const above: ManifestChainRow[] = [];
  for (const entry of rows) {
    if (typeof entry !== 'object' || entry === null) continue;
    const row = entry as Record<string, unknown>;
    const epk = row['epk'];
    const validFrom = row['validFrom'];
    if (typeof epk !== 'number' || typeof validFrom !== 'number') continue;
    const kid = row['kid'];
    const publicKey = row['publicKey'];
    if (typeof kid !== 'string' || typeof publicKey !== 'string') continue;
    row['prev'] = manifestPrevDigest(above);
    above.push({ kid, publicKey, epk, validFrom });
  }
}
