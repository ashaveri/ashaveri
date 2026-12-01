import { spawnSync } from 'node:child_process';
import { mkdtempSync, existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import {
  decodeSealedDeploymentManifest,
  generateSigningKey,
  hashRequest,
  isReceiptVersion,
  manifestPrevDigest,
  sealDeploymentManifest,
  toHex,
  type ManifestChainRow,
  type SigningKey,
} from '@ashaveri/receipt';
import { secondsOf, signedDocument, tcbInfo, testVendor } from '@ashaveri/fixtures';
import { ATTESTED_MARKING, stampedReceiptBytes, wrongMarking } from './stamped-receipt.js';
import { noteSpawn, spawnCeilingForCalls } from './support/spawn-budget.js';
/** How long one child of the built CLI may live before this file calls it a bug rather than a slow machine. */
const SPAWN_DEADLINE_MS = 10_000;

/**
 * `ashaveri verify-receipt`, driven by the published receipt vectors.
 *
 * The receipt bytes come from `packages/fixtures/data` and the verdicts asserted against them are the
 * ones that directory's own manifest states, so this suite is not free to redefine what a fixture
 * means. The policy and the deployment manifest are written per run rather than committed: they are
 * the caller's side of the transaction, and the same key and issuer appear in both because a real
 * deployment's do.
 *
 * One document is built rather than read: the marked cases need a receipt naming a marking whose region
 * the bytes handed to the command either do or do not carry, and a published row states one verdict for
 * its bytes rather than the pair a marking case turns on. Those bytes come from `stamped-receipt.ts`,
 * which builds them out of the published marked vector so
 * the only thing a case moves is the version and the digest under test.
 */

const CLI = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const DATA = fileURLToPath(new URL('../../fixtures/data/', import.meta.url));
const SPEC = fileURLToPath(new URL('../../../docs/receipt-spec.md', import.meta.url));

/** A published receipt's JSON twin: the payload as the fixtures spell it, which is hex throughout. */
interface ReceiptJson {
  protectedHeader: { alg: string; kid: string; typ: string };
  payload: {
    v: number;
    iss: string;
    ins: string;
    iat: number;
    nce: string;
    req: string;
    res: string;
    mdl: string;
    wts: string;
    meas: { tee: string; m: string };
    att: { d: string; ts: number; url: string };
    epk: number;
    tok: { p: number; c: number };
    mk?: { sch: string; d: string };
  };
}

function receiptJson(name: string): ReceiptJson {
  return JSON.parse(readFileSync(`${DATA}receipts/${name}.json`, 'utf8')) as ReceiptJson;
}

/** The receipt signing key the fixtures are issued under, as `keys/receipt-key-v1.json` publishes it. */
const KEY = JSON.parse(readFileSync(`${DATA}keys/receipt-key-v1.json`, 'utf8')) as {
  kid: string;
  publicKey: string;
};
const KID = KEY.kid;
const PUBLIC_KEY = Buffer.from(KEY.publicKey, 'hex').toString('base64url');

/** The deployment the fixture receipts are issued by, read out of one of them. */
const VALID = receiptJson('receipt-valid-v1');
const SOFTWARE = receiptJson('receipt-software-v1');

/**
 * The published receipt rows, as the fixtures manifest states them.
 *
 * This is the suite `ashaveri verify-receipt` is measured against, read once so the number of commands
 * the run below spends its budget on is the number of rows and not a figure kept beside them.
 */
const PUBLISHED_RECEIPTS = (
  JSON.parse(readFileSync(`${DATA}manifest.json`, 'utf8')) as {
    fixtures: Array<{ name: string; path: string; expected: string; responseBase64Url?: string }>;
  }
).fixtures;
const MARKED = receiptJson('receipt-marked-v1');

/**
 * The response bytes a published row states, written once to a file the command can be pointed at.
 *
 * Every receipt this format reads names a marking, and the region a marking attests is read out of the
 * response rather than out of the document, so the command refuses to run on a digest alone. A row that
 * publishes no bytes is therefore a row this suite cannot verify, and that is a fault in the fixtures
 * rather than something to work around here.
 */
const responseBodies = new Map<string, string>();
function publishedResponseBody(path: string): string | undefined {
  const entry = PUBLISHED_RECEIPTS.find((each) => `${DATA}${each.path}` === path);
  if (entry?.responseBase64Url === undefined) return undefined;
  const held = responseBodies.get(entry.responseBase64Url);
  if (held !== undefined) return held;
  const written = join(tempDir, `response-${String(responseBodies.size)}.bin`);
  writeFileSync(written, Buffer.from(entry.responseBase64Url, 'base64url'));
  responseBodies.set(entry.responseBase64Url, written);
  return written;
}
const ISSUER = VALID.payload.iss;
const INSTANCE = VALID.payload.ins;
const NONCE = VALID.payload.nce;
const REQUEST_DIGEST = VALID.payload.req;
const RESPONSE_DIGEST = VALID.payload.res;
/** The instant `iat` names, so the policy's windows close around the receipt rather than on today. */
const NOW = new Date(VALID.payload.iat * 1000).toISOString();

/** A measurement of the right width for each environment kind, which is what a policy pin has to be. */
const WRONG_SOFTWARE = '0'.repeat(64);

/** A second key's public half, for a manifest that declares a rotation this receipt did not use. */
const OTHER_KEY = Buffer.alloc(32, 7).toString('base64url');

const tempDir = mkdtempSync(join(tmpdir(), 'ashaveri-verify-receipt-'));

afterAll(() => {
  rmSync(tempDir, { recursive: true, force: true });
});

interface CliResult {
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

function runCli(args: string[], input?: Uint8Array): CliResult {
  noteSpawn(SPAWN_DEADLINE_MS);
  const result = spawnSync(process.execPath, [CLI, ...args], {
    input: input === undefined ? undefined : Buffer.from(input),
    encoding: 'utf8',
    timeout: SPAWN_DEADLINE_MS,
    killSignal: 'SIGKILL',
  });
  expect(result.error).toBeUndefined();
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

/** One file per call, under a directory that disappears with the run. */
let writtenCount = 0;
function written(name: string, data: string | Buffer): string {
  const path = join(tempDir, `${writtenCount++}-${name}`);
  writeFileSync(path, data);
  return path;
}

function receiptPath(name: string): string {
  return `${DATA}receipts/${name}.cbor`;
}

/**
 * A deployment manifest in the shape the SDK parses, as the caller would hand one over.
 *
 * The `keys[]` the case hands in is chained here, because that is what a deployment publishes: every entry
 * naming an epoch also names the digest of the entries above it. A suite that left the member out would be
 * asking the reader to accept a document its own gateway would never serve, and every epoch case below would
 * be measuring that omission rather than the window rule it names.
 */
function manifestDocument(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    v: 1,
    iss: ISSUER,
    ins: INSTANCE,
    epk: VALID.payload.epk,
    keys: chainedKeys([{ kid: KID, alg: 'Ed25519', publicKey: PUBLIC_KEY }]),
    models: [{ id: VALID.payload.mdl, wts: VALID.payload.wts }],
    meas: { tee: VALID.payload.meas.tee, m: VALID.payload.meas.m },
    ...overrides,
    ...(overrides['keys'] === undefined ? {} : { keys: chainedKeys(overrides['keys'] as Record<string, unknown>[]) }),
  });
}

/** The rows as a deployment publishes them: each declared entry digesting the declared entries above it. */
function chainedKeys(rows: readonly Record<string, unknown>[]): Record<string, unknown>[] {
  if (!Array.isArray(rows)) return rows as Record<string, unknown>[];
  const above: ManifestChainRow[] = [];
  return rows.map((entry) => {
    const epk = entry['epk'];
    const validFrom = entry['validFrom'];
    const kid = entry['kid'];
    const publicKey = entry['publicKey'];
    if (typeof epk !== 'number' || typeof validFrom !== 'number') return { ...entry };
    if (typeof kid !== 'string' || typeof publicKey !== 'string') return { ...entry };
    const prev = manifestPrevDigest(above);
    above.push({ kid, publicKey, epk, validFrom });
    return { ...entry, prev };
  });
}

/** A policy document pinning all four families, which is what a customer of a deployment writes. */
function policyDocument(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    v: 1,
    issuers: [ISSUER],
    instances: [INSTANCE],
    keys: { [KID]: PUBLIC_KEY },
    measurements: { [VALID.payload.meas.tee]: [VALID.payload.meas.m], [SOFTWARE.payload.meas.tee]: [SOFTWARE.payload.meas.m] },
    maxReceiptAgeSeconds: 300,
    maxEvidenceAgeSeconds: 900,
    ...overrides,
  });
}

function policyFile(overrides: Record<string, unknown> = {}): string {
  return written('policy.json', policyDocument(overrides));
}

function manifestFile(overrides: Record<string, unknown> = {}): string {
  return written('manifest.json', manifestDocument(overrides));
}

/**
 * The key a sealed copy of this deployment's document is sealed under, and a second key that seals
 * nothing here. Built once because every case below has to name the same public half on the command
 * line as the file does in its header.
 */
const SEALING_KEY = generateSigningKey();
const SEALING_KID = toHex(SEALING_KEY.kid);
const STRANGER_KEY = generateSigningKey();
const STRANGER_KID = toHex(STRANGER_KEY.kid);

/** The designation string `--manifest-key` takes for a key: its public half, canonical base64url. */
function designationOf(key: SigningKey): string {
  return Buffer.from(key.publicKey).toString('base64url');
}

const DESIGNATED_SEALING_KEY = designationOf(SEALING_KEY);
const DESIGNATED_STRANGER_KEY = designationOf(STRANGER_KEY);

/** A manifest file in the shape a deployment that was handed a signing identity serves it. */
function sealedManifestFile(text: string, key: SigningKey): string {
  return written('manifest.cbor', Buffer.from(sealDeploymentManifest(new TextEncoder().encode(text), key)));
}

const BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/**
 * A spelling of a canonical key that decodes to its bytes without being what any encoder writes.
 *
 * The last character of a 43-character encoding carries two bits an encoder never sets, so the other
 * three alphabet positions in its group of four decode to the same 32 bytes. That is the case the
 * policy file's `base64Url32` refuses, and this flag has to refuse it the same way or copying a key
 * between the two channels gives two answers.
 */
function nonCanonicalSpelling(value: string): string {
  const last = BASE64URL_ALPHABET.indexOf(value.charAt(value.length - 1));
  const neighbour = last % 4 === 3 ? last - 1 : last + 1;
  return `${value.slice(0, -1)}${BASE64URL_ALPHABET[neighbour]}`;
}

/**
 * A sealed manifest whose document was replaced, in place, by one exactly as long.
 *
 * The payload travels as a byte string, so a same-length swap leaves an envelope that still decodes
 * and leaves the signature as the only thing that can notice the bytes are not the ones that were
 * signed. That is the state of a manifest that moved after a deployment sealed it.
 */
function sealedAroundSwappedDocument(signed: string, swapped: string, key: SigningKey): Buffer {
  const original = new TextEncoder().encode(signed);
  const replacement = Buffer.from(swapped, 'utf8');
  if (original.length !== replacement.length) {
    throw new Error('a swapped payload has to be exactly as long, or the envelope would not decode');
  }
  // The document goes in as a plain `Uint8Array` rather than the `Buffer` the search below needs: the
  // canonical CBOR writer in the format package takes a `Buffer` apart as the object it is instead of
  // encoding its bytes, and the envelope that comes out is nothing a reader calls a sealed manifest.
  const sealed = Buffer.from(sealDeploymentManifest(original, key));
  const at = sealed.indexOf(Buffer.from(original));
  if (at < 0) {
    throw new Error('the sealed envelope carries no copy of the document it was built from');
  }
  replacement.copy(sealed, at);
  return sealed;
}

interface RunOptions {
  readonly receipt?: string;
  readonly policy?: string;
  readonly manifest?: string;
  readonly manifestKeys?: readonly string[];
  readonly nonce?: string;
  readonly requestBody?: string;
  readonly requestDigest?: string;
  readonly responseBody?: string;
  readonly responseDigest?: string;
  readonly now?: string;
  readonly json?: boolean;
  /** Flags this suite passes through to the command untouched, one token each, already spelled as typed. */
  readonly extra?: readonly string[];
}

/**
 * A full, honest run: every input the verdict is reached from.
 *
 * Each piece is replaceable on its own because every refusal this command owes is a refusal of one
 * input, and a test that rebuilt the whole command line per case could not show which one moved. A
 * digest is left out only when the bytes it stands for are given, which is why the two share a slot.
 */
function argsFor(options: RunOptions): string[] {
  const receipt = options.receipt ?? receiptPath('receipt-valid-v1');
  const args = ['verify-receipt', receipt];
  const requestDigest = options.requestBody === undefined ? (options.requestDigest ?? REQUEST_DIGEST) : undefined;
  // A caller naming no response at all gets the bytes the receipt's own row publishes, because the command
  // reads the marked region out of them. A caller naming a digest names one deliberately: the refusal this
  // suite is looking for is the one between that digest and the receipt.
  const responseBody =
    options.responseBody ?? (options.responseDigest === undefined ? publishedResponseBody(receipt) : undefined);
  const flags: [string, string | readonly string[] | undefined][] = [
    ['--policy', options.policy ?? policyFile()],
    ['--manifest', options.manifest ?? manifestFile()],
    ['--manifest-key', options.manifestKeys],
    ['--nonce', options.nonce ?? NONCE],
    ['--request-body', options.requestBody],
    ['--request-hash', requestDigest],
    ['--response-body', responseBody],
    ['--response-hash', responseBody === undefined ? options.responseDigest : undefined],
    ['--now', options.now ?? NOW],
  ];
  for (const [flag, value] of flags) {
    if (value === undefined) continue;
    for (const one of typeof value === 'string' ? [value] : value) {
      // Spelled as one token because a base64url value may begin with a dash, and a bare dash begins
      // an option to `parseArgs`, not the value of the one before it.
      args.push(`${flag}=${one}`);
    }
  }
  for (const one of options.extra ?? []) args.push(one);
  if (options.json ?? true) {
    args.push('--json');
  }
  return args;
}

function verdictOf(result: CliResult): Record<string, unknown> {
  return JSON.parse(result.stdout) as Record<string, unknown>;
}

/**
 * The body of one heading in a markdown document, up to the next heading of its own level or a
 * shallower one. Bounding the read is the point: a claim pinned to a section must not be satisfiable
 * by the same words standing somewhere else in the file.
 */
function sectionBody(markdown: string, heading: string): string {
  const lines = markdown.split('\n');
  const start = lines.indexOf(heading);
  if (start < 0) {
    throw new Error(`${heading} is not a heading in the specification`);
  }
  const depth = heading.search(/[^#]/u);
  const rest = lines.slice(start + 1);
  const end = rest.findIndex((line) => /^#{1,6} /u.test(line) && line.search(/[^#]/u) <= depth);
  return (end < 0 ? rest : rest.slice(0, end)).join('\n');
}

/** The response bytes a published marking vector publishes, as the file the caller would keep. */
function markingBody(vector: string): string {
  const suite = JSON.parse(readFileSync(`${DATA}marking-v1.json`, 'utf8')) as {
    vectors: { name: string; responseBase64Url: string; dHex: string }[];
  };
  const found = suite.vectors.find((each) => each.name === vector);
  if (found === undefined) {
    throw new Error(`the marking suite publishes no vector named '${vector}'`);
  }
  return written(`${vector}.response`, Buffer.from(found.responseBase64Url, 'base64url'));
}

describe('ashaveri verify-receipt', () => {
  it('verifies a published receipt from files alone and prints every pin it matched', () => {
    const human = runCli(argsFor({ json: false }));
    expect(human.stderr).toBe('');
    expect(human.status).toBe(0);
    expect(human.stdout).toContain('receipt verified (COSE_Sign1, payload v1, EdDSA over the signed bytes)');
    expect(human.stdout).toContain(`  kid:              ${KID}`);
    expect(human.stdout).toContain(`  issuer:           ${ISSUER}`);
    expect(human.stdout).toContain(`  nonce:            ${NONCE} (the value this run was told to expect)`);
    expect(human.stdout).toContain(
      `  key epoch:        ${VALID.payload.epk}, adjudicated against the manifest's declaration (current-epoch): epoch ${VALID.payload.epk} is the only epoch this manifest declares, and the key is one of the keys it lists`,
    );
    expect(human.stdout).toContain('  manifest seal:    the deployment manifest is unsigned');
    expect(human.stdout).toContain(`  pinned:           issuer: the policy's 'issuers' pin matched`);
    expect(human.stdout).toContain('  pinned:           receipt key:');
    expect(human.stdout).toContain('  pinned:           measurement:');
    expect(human.stdout).toContain('  not checked:      the evidence document behind att.d');
  });

  it('reads the receipt from stdin when the argument is -', () => {
    const bytes = readFileSync(receiptPath('receipt-valid-v1'));
    const body = publishedResponseBody(receiptPath('receipt-valid-v1'));
    expect(runCli(argsFor({ receipt: '-', responseBody: body }), bytes).status).toBe(0);
  });

  it('reports a machine-readable verdict naming the pins, the files and the windows', () => {
    const policy = policyFile();
    const manifest = manifestFile();
    const result = runCli(argsFor({ policy, manifest }));
    expect(result.status).toBe(0);
    const out = verdictOf(result);
    expect(out.ok).toBe(true);
    expect(out.format).toBe('COSE_Sign1');
    expect(out.payloadVersion).toBe(1);
    expect(out.kid).toBe(KID);
    expect(out.issuer).toBe(ISSUER);
    expect(out.instance).toBe(INSTANCE);
    expect(out.nonce).toBe(NONCE);
    expect(out.keyEpoch).toEqual({
      receipt: VALID.payload.epk,
      manifest: VALID.payload.epk,
      accepted: true,
      basis: 'current-epoch',
      validFrom: null,
      validTo: null,
      superseded: false,
      reason: expect.stringContaining('the only epoch this manifest declares'),
    });
    expect(out.manifestSeal).toEqual({
      sealed: false,
      authenticated: false,
      kid: null,
      policyDesignatesManifestKey: false,
      advisory: expect.stringContaining('no manifest signing key is pinned'),
    });
    expect(out.measurement).toEqual({ tee: VALID.payload.meas.tee, m: VALID.payload.meas.m });
    expect(out.requestDigest).toEqual({ sha256: REQUEST_DIGEST, takenFrom: 'the --request-hash value as written' });
    expect(out.markedRegion).toEqual({ scheme: 'none', sha256: VALID.payload.mk?.d });
    expect(out.evidence).toEqual({ digest: VALID.payload.att.d, timestamp: VALID.payload.att.ts, documentChecked: false });
    expect(out.policy).toEqual({ digest: expect.stringMatching(/^sha256:[0-9a-f]{64}$/u), file: policy });
    expect(out.manifest).toEqual({ file: manifest, issuer: ISSUER, instance: INSTANCE, declaredKeys: [KID] });
    expect(out.windows).toEqual({ receiptSeconds: 300, evidenceSeconds: 900 });
    expect(out.pinned).toHaveLength(4);
    // A policy file format carries no field for manifest signing keys and this run named none on the
    // command line, so this family is the one question neither channel asked.
    expect(out.notPinned).toEqual([
      "manifest key: the policy file names no 'manifestKeys' pin and no --manifest-key was given, so no seal was checked",
    ]);
    expect(out.manifestKeyDesignation).toEqual([]);
    expect(out.manifestKeyDesignationOutsidePolicyDigest).toBe(false);
    expect(out.notChecked).toEqual(['the evidence document behind att.d, which this command does not fetch']);
  });

  it('reports the seal a sealed manifest file carries and says what it proves', () => {
    // The wrapper is read from the first byte of the file rather than from its name, and nothing in a
    // policy file can designate a manifest signer, so the honest answer is that the bytes are whole and
    // their author is unknown to this run.
    const key = generateSigningKey();
    const sealed = sealDeploymentManifest(new TextEncoder().encode(manifestDocument()), key);
    const manifest = written('manifest.cbor', Buffer.from(sealed));
    const result = runCli(argsFor({ manifest }));
    expect(result.status).toBe(0);
    const out = verdictOf(result);
    expect(out.manifestSeal).toEqual({
      sealed: true,
      authenticated: false,
      kid: toHex(key.kid),
      policyDesignatesManifestKey: false,
      advisory: expect.stringContaining('names no manifest signing key'),
    });
    expect(out.keyEpoch).toMatchObject({ accepted: true, basis: 'current-epoch' });
    const human = runCli(argsFor({ manifest, json: false }));
    expect(human.stdout).toContain(`  manifest seal:    the deployment manifest arrived sealed under key ${toHex(key.kid)}`);
  });

  /**
   * The rows of the manifest-authentication table that only a designated key can reach, in both
   * directions. The two advisory rows are the cases above, which a designation leaves exactly as they
   * were; the four refusals below are what naming a signer costs, and the pass among them is what the
   * flag exists to make possible.
   */
  describe('--manifest-key', () => {
    it('authenticates a sealed manifest under a designated key and names where that key came from', () => {
      const policy = policyFile();
      const manifest = sealedManifestFile(manifestDocument(), SEALING_KEY);
      const result = runCli(argsFor({ policy, manifest, manifestKeys: [DESIGNATED_SEALING_KEY] }));
      expect(result.stderr).toBe('');
      expect(result.status).toBe(0);
      const out = verdictOf(result);
      expect(out.manifestSeal).toEqual({
        sealed: true,
        authenticated: true,
        kid: SEALING_KID,
        policyDesignatesManifestKey: true,
        advisory: null,
      });
      expect(out.manifestKeyDesignation).toEqual([
        { kid: SEALING_KID, publicKey: DESIGNATED_SEALING_KEY, source: '--manifest-key' },
      ]);
      expect(out.manifestKeyDesignationOutsidePolicyDigest).toBe(true);
      expect(out.pinned).toContain(
        'manifest key: the manifest seal verified under a key designated by --manifest-key on this command line, which no part of the cited policy digest covers',
      );
      expect(out.notPinned).toEqual([]);

      // The designation joins the policy the session enforces and not the document whose digest the run
      // cites: the same file hashes the same whether or not a key was typed beside it, which is the
      // asymmetry every line above is there to make visible.
      const unDesignated = runCli(argsFor({ policy, manifest: manifestFile() }));
      expect(unDesignated.status).toBe(0);
      expect(verdictOf(unDesignated).policy).toEqual(out.policy);

      const human = runCli(argsFor({ policy, manifest, manifestKeys: [DESIGNATED_SEALING_KEY], json: false }));
      expect(human.stderr).toBe('');
      expect(human.status).toBe(0);
      expect(human.stdout).toContain(
        `  designated key:   ${SEALING_KID} = ${DESIGNATED_SEALING_KEY} (designated by --manifest-key on this command line)`,
      );
      expect(human.stdout).toContain(
        '  key source:       the policy digest above designates no manifest signing key, so the seal below was checked against what this command line handed over',
      );
      expect(human.stdout).toContain(
        `  manifest seal:    sealed, and verified under the manifest key for ${SEALING_KID}, designated by --manifest-key on this command line`,
      );
      expect(human.stdout).toContain('  pinned:           manifest key:');
    });

    it('refuses a sealed manifest whose seal was made by a key nobody designated', () => {
      const manifest = sealedManifestFile(manifestDocument(), SEALING_KEY);
      const result = runCli(argsFor({ manifest, manifestKeys: [DESIGNATED_STRANGER_KEY] }));
      expect(result.status).toBe(1);
      const out = verdictOf(result);
      expect(out.code).toBe('MANIFEST_NOT_AUTHENTICATED');
      expect(out.message).toContain(`sealed under key ${SEALING_KID}, which this policy does not designate`);
    });

    it('refuses a sealed manifest whose bytes moved after it was signed, and only after a key made the check possible', () => {
      // The swapped document differs from the sealed one in the order two members of one `models[]` entry
      // are written in, which parses to exactly the declaration the sealed document states: the seal is
      // verified before the document is parsed, so the refusal can only be about the bytes having moved
      // rather than about anything this run weighs a receipt against. Sealing the same swapped document
      // under the same key is the control that says so, and it passes.
      const moved = manifestDocument({
        models: [{ wts: VALID.payload.wts, id: VALID.payload.mdl }],
      });
      expect(moved.length).toBe(manifestDocument().length);
      const swapped = sealedAroundSwappedDocument(manifestDocument(), moved, SEALING_KEY);
      const seal = decodeSealedDeploymentManifest(swapped);
      expect(toHex(seal.header.kid)).toBe(SEALING_KID);
      expect(new TextDecoder().decode(seal.payloadBytes)).toBe(moved);

      const result = runCli(argsFor({ manifest: written('swapped.cbor', swapped), manifestKeys: [DESIGNATED_SEALING_KEY] }));
      expect(result.status).toBe(1);
      const out = verdictOf(result);
      expect(out.code).toBe('MANIFEST_SIGNATURE_INVALID');
      expect(out.message).toContain('does not verify under the key pinned for it');

      const sealedMoved = sealedManifestFile(moved, SEALING_KEY);
      const control = runCli(argsFor({ manifest: sealedMoved, manifestKeys: [DESIGNATED_SEALING_KEY] }));
      expect(control.status).toBe(0);
      expect(verdictOf(control).manifestSeal).toMatchObject({ authenticated: true, kid: SEALING_KID });
    });

    it('refuses an unsigned manifest once a key has been designated, which is the verdict the flag changes', () => {
      const manifest = manifestFile();
      const result = runCli(argsFor({ manifest, manifestKeys: [DESIGNATED_SEALING_KEY] }));
      expect(result.status).toBe(1);
      const out = verdictOf(result);
      expect(out.code).toBe('MANIFEST_NOT_AUTHENTICATED');
      expect(out.message).toContain('served an unsigned manifest while this policy designates 1 key');
    });

    it('leaves an unsigned manifest an advisory when no key was designated, which is the default the flag does not touch', () => {
      const manifest = manifestFile();
      const result = runCli(argsFor({ manifest }));
      expect(result.status).toBe(0);
      const out = verdictOf(result);
      expect(out.manifestSeal).toMatchObject({
        sealed: false,
        authenticated: false,
        kid: null,
        policyDesignatesManifestKey: false,
        advisory: expect.stringContaining('the deployment manifest is unsigned'),
      });
      expect(out.manifestKeyDesignation).toEqual([]);
      expect(out.manifestKeyDesignationOutsidePolicyDigest).toBe(false);
      expect(out.notPinned).toEqual([
        "manifest key: the policy file names no 'manifestKeys' pin and no --manifest-key was given, so no seal was checked",
      ]);
      const human = runCli(argsFor({ manifest, json: false }));
      expect(human.status).toBe(0);
      expect(human.stdout).toContain('  manifest seal:    the deployment manifest is unsigned');
      expect(human.stdout).not.toContain('  designated key:');
      expect(human.stdout).not.toContain('  key source:');
    });

    it('refuses a key that is not the canonical base64url spelling of its own bytes, and names the one that is', () => {
      const spelled = nonCanonicalSpelling(DESIGNATED_SEALING_KEY);
      expect(spelled).not.toBe(DESIGNATED_SEALING_KEY);
      const result = runCli(argsFor({ manifestKeys: [spelled], json: false }));
      expect(result.status).toBe(2);
      expect(result.stderr).toContain(
        `--manifest-key is not the canonical base64url spelling of its own bytes, which are ${DESIGNATED_SEALING_KEY}`,
      );
    });

    it('refuses an argument that is not a manifest signing key by the flag that carried it', () => {
      const short = runCli(argsFor({ manifestKeys: [DESIGNATED_SEALING_KEY.slice(0, 42)], json: false }));
      expect(short.status).toBe(2);
      expect(short.stderr).toContain(
        '--manifest-key must be the base64url of 32 bytes, which is 43 characters and no padding',
      );

      const notAKey = runCli(argsFor({ manifestKeys: ['not-a-key'], json: false }));
      expect(notAKey.status).toBe(2);
      expect(notAKey.stderr).toContain('--manifest-key must be the base64url of 32 bytes');
      expect(notAKey.stderr).toContain("Try 'ashaveri --help'");
    });

    it('checks every designated key, whichever place in the list the matching one sits', () => {
      const manifest = sealedManifestFile(manifestDocument(), SEALING_KEY);
      for (const keys of [[DESIGNATED_STRANGER_KEY, DESIGNATED_SEALING_KEY], [DESIGNATED_SEALING_KEY, DESIGNATED_STRANGER_KEY]]) {
        const result = runCli(argsFor({ manifest, manifestKeys: keys }));
        expect(result.status).toBe(0);
        const out = verdictOf(result);
        expect(out.manifestSeal).toMatchObject({ authenticated: true, kid: SEALING_KID });
        expect(out.manifestKeyDesignation).toEqual(
          keys.map((one) => ({
            kid: one === DESIGNATED_SEALING_KEY ? SEALING_KID : STRANGER_KID,
            publicKey: one,
            source: '--manifest-key',
          })),
        );
      }
    });

    it('counts one designated key once, however many times it was typed', () => {
      const manifest = sealedManifestFile(manifestDocument(), SEALING_KEY);
      const result = runCli(argsFor({ manifest, manifestKeys: [DESIGNATED_SEALING_KEY, DESIGNATED_SEALING_KEY] }));
      expect(result.status).toBe(0);
      expect(verdictOf(result).manifestKeyDesignation).toEqual([
        { kid: SEALING_KID, publicKey: DESIGNATED_SEALING_KEY, source: '--manifest-key' },
      ]);
    });

    it('names the flag in the help text and in its own line of the usage', () => {
      const help = runCli(['--help']);
      expect(help.stdout).toContain('[--manifest-key <b64url>]...');
      expect(help.stdout).toContain('--manifest-key <b64url>');
      expect(help.stdout).toContain('MANIFEST_NOT_AUTHENTICATED');
    });

    it('states the designation channel once in the specification, spelling the flag as this command does', () => {
      // The specification is where a reader learns that a manifest signing key has to arrive from
      // somewhere the deployment does not control, and this command is where one arrives. Two voices
      // for one rule is how a document starts disagreeing with itself, so the channel is named in one
      // place, under the section that decides what a policy file cannot carry, and the flag it names is
      // the flag this program parses.
      const spec = readFileSync(SPEC, 'utf8');
      const mentions = spec.split('--manifest-key').length - 1;
      expect(mentions).toBe(1);
      const section = sectionBody(spec, '### 5.1 Verification modes');
      expect(section).toContain('ashaveri verify-receipt --manifest-key <base64url>');
      expect(section).toContain('repeatable');
      expect(section).toContain('the digest covers none of them');
      expect(section).toContain('the policy file format carries no such field');
      const help = runCli(['--help']);
      expect(help.stdout).toContain('--manifest-key');
      expect(help.stdout).toContain('Repeatable, one key per flag');
    });
  });

  it('refuses a signed receipt handed to it as a manifest', () => {
    // Both documents are `COSE_Sign1`, both verify under a key a reader trusted, and only the protected
    // content type says which claim is being read, so the confusion is a refusal rather than a verdict.
    const result = runCli(argsFor({ manifest: receiptPath('receipt-valid-v1') }));
    expect(result.status).toBe(1);
    expect(verdictOf(result).code).toBe('BAD_PROTECTED_HEADER');
  });

  it('adjudicates the epoch against a declared window and reports the retention', () => {
    const keys = [
      { kid: KID, alg: 'Ed25519', publicKey: PUBLIC_KEY, epk: VALID.payload.epk, validFrom: VALID.payload.iat - 1000 },
      { kid: 'e'.repeat(64), alg: 'Ed25519', publicKey: OTHER_KEY, epk: 4, validFrom: VALID.payload.iat + 1000 },
    ];
    const result = runCli(argsFor({ manifest: manifestFile({ epk: 4, keys }) }));
    expect(result.status).toBe(0);
    expect(verdictOf(result).keyEpoch).toEqual({
      receipt: VALID.payload.epk,
      manifest: 4,
      accepted: true,
      basis: 'windows',
      validFrom: VALID.payload.iat - 1000,
      validTo: VALID.payload.iat + 1000,
      superseded: true,
      reason: expect.stringContaining('was superseded by 4 and the deployment still retains its key'),
    });
    const human = runCli(argsFor({ manifest: manifestFile({ epk: 4, keys }), json: false }));
    expect(human.stdout).toContain(
      `  key epoch:        ${VALID.payload.epk}, adjudicated against the manifest's declaration (windows, window ${VALID.payload.iat - 1000} to ${String(VALID.payload.iat + 1000)})`,
    );
  });

  it('refuses a receipt whose epoch the manifest never declared', () => {
    const keys = [{ kid: KID, alg: 'Ed25519', publicKey: PUBLIC_KEY, epk: 9, validFrom: 1 }];
    const result = runCli(argsFor({ manifest: manifestFile({ epk: 9, keys }) }));
    expect(result.status).toBe(1);
    const out = verdictOf(result);
    expect(out.code).toBe('MANIFEST_EPOCH_UNDECLARED');
    expect(out.message).toContain(`epoch ${VALID.payload.epk} is declared by no entry of this manifest`);
  });

  it('refuses a receipt stamped outside the window its epoch was given', () => {
    const keys = [
      { kid: KID, alg: 'Ed25519', publicKey: PUBLIC_KEY, epk: VALID.payload.epk, validFrom: VALID.payload.iat + 1 },
    ];
    const result = runCli(argsFor({ manifest: manifestFile({ keys }) }));
    expect(result.status).toBe(1);
    const out = verdictOf(result);
    expect(out.code).toBe('MANIFEST_EPOCH_DISAGREES');
    expect(out.message).toContain('outside the epoch');
  });

  /**
   * The two refusals a reading earns against the manifest that declares what is served.
   *
   * Both are reached through a sealed document and a designated key, because a manifest this run could not
   * authenticate declares nothing and answers neither code. The cases vary one member of the published
   * helper's `models[]` row, which is the member this command now weighs against the receipt's own `mdl`
   * and `wts`.
   */
  describe("the weights digest against the authenticated manifest's declaration", () => {
    it('refuses a model the authenticated manifest declares nothing about', () => {
      const manifest = sealedManifestFile(manifestDocument({ models: [] }), SEALING_KEY);
      const result = runCli(argsFor({ manifest, manifestKeys: [DESIGNATED_SEALING_KEY] }));
      expect(result.status).toBe(1);
      const out = verdictOf(result);
      expect(out.code).toBe('MODEL_UNDECLARED');
      expect(out.message).toContain(`declares no model with id '${VALID.payload.mdl}'`);
      expect(out.message).toContain('carries 0 entries');
      expect(out.message).toContain(`the weights digest this receipt states (${VALID.payload.wts})`);
    });

    it('refuses a reading the authenticated manifest declares otherwise, naming both digests', () => {
      const declared = 'f'.repeat(64);
      const manifest = sealedManifestFile(
        manifestDocument({ models: [{ id: VALID.payload.mdl, wts: declared }] }),
        SEALING_KEY,
      );
      const result = runCli(argsFor({ manifest, manifestKeys: [DESIGNATED_SEALING_KEY] }));
      expect(result.status).toBe(1);
      const out = verdictOf(result);
      expect(out.code).toBe('WEIGHTS_DISAGREE');
      expect(out.message).toContain(`declares model '${VALID.payload.mdl}' with weights ${declared}`);
      expect(out.message).toContain(`and this receipt states ${VALID.payload.wts}`);
    });
  });

  it('names which pins a thin policy left unchecked instead of counting them as passes', () => {
    const thin = written('thin-policy.json', JSON.stringify({ v: 1, keys: { [KID]: PUBLIC_KEY } }));
    const result = runCli(argsFor({ policy: thin }));
    expect(result.status).toBe(0);
    const out = verdictOf(result);
    expect(out.pinned).toEqual(["receipt key: the policy's 'keys' pin matched"]);
    expect(out.notPinned).toEqual([
      "issuer: the policy names no 'issuers' pin, so nothing was compared",
      "instance: the policy names no 'instances' pin, so nothing was compared",
      "manifest key: the policy file names no 'manifestKeys' pin and no --manifest-key was given, so no seal was checked",
      "measurement: the policy names no 'measurements' pin, so nothing was compared",
    ]);
  });

  it('checks a marked receipt against the response bytes and reports the region it read', () => {
    const body = markingBody('buffered-member');
    const result = runCli(argsFor({ receipt: receiptPath('receipt-marked-v1'), responseBody: body, json: false }));
    expect(result.stderr).toBe('');
    expect(result.status).toBe(0);
    expect(result.stdout).toContain(`  response digest:  ${MARKED.payload.res}, sha256 of the bytes in ${body}`);
    expect(result.stdout).toContain(`  marked region:    ${MARKED.payload.mk?.d} (provenance-v1)`);
    const json = runCli(argsFor({ receipt: receiptPath('receipt-marked-v1'), responseBody: body }));
    expect(verdictOf(json).markedRegion).toEqual({ scheme: 'provenance-v1', sha256: MARKED.payload.mk?.d });
  });

  it('refuses to check a receipt on a hand-written response digest', () => {
    // Every payload this format reads names `mk`, so every receipt owed by a caller is the same case and
    // there is no version left to let through. The requirement is the half that fails quietly: keyed to a
    // member and a version list it lets the document off that list through to a verification that never
    // runs the step, reports `verified`, and says nothing about the material it did not have.
    const result = runCli(argsFor({ receipt: receiptPath('receipt-marked-v1'), responseDigest: RESPONSE_DIGEST, json: false }));
    expect(result.status).toBe(2);
    expect(result.stdout).toBe('');
    expect(result.stderr).toContain('--response-body is required and --response-hash cannot carry that check');
  });

  it('refuses a marked receipt whose response bytes no longer carry the attested region', () => {
    const body = markingBody('region-stripped');
    const result = runCli(argsFor({ receipt: receiptPath('receipt-marked-v1'), responseBody: body }));
    expect(result.status).toBe(1);
    expect(verdictOf(result).code).toBe('RESPONSE_HASH_MISMATCH');
  });

  it('refuses a receipt whose response bytes do not carry the region it attests', () => {
    // The pair this command exists to close over: a validly signed receipt whose `mk.d` digests something
    // other than the marked region of the bytes handed for it. Every other step holds, the signature among
    // them, so the only answer a reader is owed is the marking's own refusal.
    const receipt = written('stamped-mismatch.cbor', Buffer.from(stampedReceiptBytes(wrongMarking())));
    const result = runCli(argsFor({ receipt, responseBody: markingBody('buffered-member') }));
    expect(result.status).toBe(1);
    expect(verdictOf(result).code).toBe('MARK_MISMATCH');
  });

  it('checks the region a receipt attesting no mark names, and prints that it read one', () => {
    // `sch: "none"` is not an absence: it is the attestation that no region of this response is marked, so
    // the receipt owes the same reading as a marked one and the report prints the empty region rather than
    // falling silent about a claim the document makes. The digest of that empty region is what the row's
    // own payload carries, and a report that printed nothing here would misdescribe the verdict.
    const result = runCli(argsFor({ receipt: receiptPath('receipt-valid-v1'), json: false }));
    expect(result.stderr).toBe('');
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('receipt verified (COSE_Sign1, payload v1, EdDSA over the signed bytes)');
    expect(result.stdout).toContain(`  marked region:    ${VALID.payload.mk?.d} (none), read off the response bytes above`);
    expect(verdictOf(runCli(argsFor({ receipt: receiptPath('receipt-valid-v1') }))).markedRegion).toEqual({
      scheme: 'none',
      sha256: VALID.payload.mk?.d,
    });
  });

  it('checks a receipt against the response bytes and reports the region it read', () => {
    // The marked half of the pair above, and the projection half of this case: both renderings have to say
    // what the payload names, read from the bytes the caller handed rather than from the digest.
    const receipt = written('stamped-attested.cbor', Buffer.from(stampedReceiptBytes(ATTESTED_MARKING)));
    const body = markingBody('buffered-member');
    const human = runCli(argsFor({ receipt, responseBody: body, json: false }));
    expect(human.stderr).toBe('');
    expect(human.status).toBe(0);
    expect(human.stdout).toContain('receipt verified (COSE_Sign1, payload v1, EdDSA over the signed bytes)');
    expect(human.stdout).toContain(`  marked region:    ${MARKED.payload.mk?.d} (${ATTESTED_MARKING.sch}), read off the response bytes above`);
    const json = verdictOf(runCli(argsFor({ receipt, responseBody: body })));
    expect(json.markedRegion).toEqual({ scheme: ATTESTED_MARKING.sch, sha256: MARKED.payload.mk?.d });
  });

  it('drives every published vector to the verdict the fixtures manifest states', { timeout: spawnCeilingForCalls(PUBLISHED_RECEIPTS.length, SPAWN_DEADLINE_MS) }, () => {
    const stated = new Map(PUBLISHED_RECEIPTS.map((each) => [each.name, each]));
    expect(stated.size).toBeGreaterThan(4);
    // The marked vector is covered by its own three cases above, because its check is carried by the
    // response bytes rather than by a digest; the rest run here on the digests their JSON twins state,
    // and on the response bytes their own row states where a payload names a marking to check.
    const drivenApart = ['receipt-marked-v1'];
    for (const [name, fixture] of stated) {
      if (drivenApart.includes(name)) continue;
      // A row whose payload will not parse publishes no twin, and the request every fixture is issued
      // under is the one the published valid document digests: those rows are refused before a claim of
      // theirs is read, so which claims they are handed is not what the case is about.
      const twin = existsSync(`${DATA}receipts/${name}.json`) ? receiptJson(name) : null;
      const responseBytes =
        fixture.responseBase64Url === undefined ? undefined : Buffer.from(fixture.responseBase64Url, 'base64url');
      const result = runCli(
        argsFor({
          receipt: `${DATA}${fixture.path}`,
          requestDigest: (twin ?? VALID).payload.req,
          responseDigest: twin?.payload.res,
          responseBody: responseBytes === undefined ? undefined : written(`${name}-response`, responseBytes),
        }),
      );
      if (fixture.expected === 'verify-ok') {
        expect(result.status, name).toBe(0);
        expect(verdictOf(result).ok, name).toBe(true);
      } else {
        expect(result.status, name).toBe(1);
        expect(verdictOf(result).code, name).toBe(fixture.expected);
      }
    }
    // One command per published row, and the rows are the suite: the window this case is given is read
    // from their count in the header above, where the children's deadlines are added.
  });

  it('refuses a version 2 receipt when --accept-version narrows it away, and takes it by default and at [2]', () => {
    // The published `receipt-enc-plain-v2` row is the same shape the drive-every-vector case already reads to
    // verify-ok, so the only thing these three runs move is the set the caller names. The refusal is owed by the
    // pre-read decode, which reads the payload's number before any policy, manifest or window is reached, so it is
    // a refusal of the version and nothing else.
    const v2 = receiptJson('receipt-enc-plain-v2');
    const base: RunOptions = { receipt: receiptPath('receipt-enc-plain-v2'), requestDigest: v2.payload.req };
    const defaulted = runCli(argsFor(base));
    expect(defaulted.status).toBe(0);
    expect(verdictOf(defaulted).payloadVersion).toBe(2);
    const widened = runCli(argsFor({ ...base, extra: ['--accept-version=2'] }));
    expect(widened.status).toBe(0);
    expect(verdictOf(widened).payloadVersion).toBe(2);
    const refused = runCli(argsFor({ ...base, extra: ['--accept-version=1'] }));
    expect(refused.status).toBe(1);
    const verdict = verdictOf(refused);
    expect(verdict.code).toBe('UNSUPPORTED_VERSION');
    expect(String(verdict.message)).toContain('receipt payload version 2 is not in acceptedVersions [1]');
  });

  it('refuses a payload version the format does not parse as the typing it is, before reading a document', () => {
    // A number outside the versions `@ashaveri/receipt` parses names no reading that package can take, so the
    // set this line asks for holds nothing the reader could honour and the argument, not the document, is
    // what is wrong. That is the same duty as refusing a mistyped signing key: answered as usage, with exit 2
    // and no verdict printed. The number is one the format itself declines rather than one this file lists,
    // so a third version joining the parsed set moves this case instead of quietly leaving it stale.
    const published = Number(receiptJson('receipt-enc-plain-v2').payload.v);
    let outside = published;
    for (let step = 0; step < 16 && isReceiptVersion(outside); step += 1) outside += 1;
    expect(isReceiptVersion(outside)).toBe(false);

    const refused = runCli(argsFor({ extra: [`--accept-version=${String(outside)}`], json: false }));
    expect(refused.status).toBe(2);
    expect(refused.stderr).toContain(`--accept-version ${String(outside)} is not a payload version this package parses`);
    expect(refused.stderr).not.toContain('UNSUPPORTED_VERSION');
    expect(refused.stdout).toBe('');

    // The refusal cannot be a blanket rejection of the flag: the number a published document states, read out
    // of that document rather than typed here, is taken and reaches a verdict about that document.
    const v2 = receiptJson('receipt-enc-plain-v2');
    const taken = runCli(
      argsFor({
        receipt: receiptPath('receipt-enc-plain-v2'),
        requestDigest: v2.payload.req,
        extra: [`--accept-version=${String(published)}`],
      }),
    );
    expect(taken.status).toBe(0);
    expect(verdictOf(taken).payloadVersion).toBe(published);

    // The two documents a reader meets before typing the flag carry both refusals, and nothing above reads
    // them: the help entry this program prints, and the verb's one-line row in the README's table.
    const help = runCli(['--help']).stdout;
    const at = help.indexOf('  --accept-version <n>');
    expect(at).toBeGreaterThan(-1);
    const after = help.slice(at);
    const nextOption = after.slice(3).search(/^\s{2}--/mu);
    const entry = nextOption < 0 ? after : after.slice(0, nextOption + 3);
    expect(entry).toContain('UNSUPPORTED_VERSION');
    expect(entry).toContain('usage error');

    const row = readFileSync(new URL('../../../README.md', import.meta.url), 'utf8')
      .split('\n')
      .find((line) => line.startsWith('| `verify-receipt <receipt>` |'));
    if (row === undefined) throw new Error("the README's table has no verify-receipt row to check");
    expect(row).toContain('`--accept-version <n>`');
    expect(row).toContain('UNSUPPORTED_VERSION');
    expect(row).toContain('usage error');
  });

  it('refuses a receipt whose measurement is not the one the policy pins', () => {
    const policy = policyFile({ measurements: { [SOFTWARE.payload.meas.tee]: [WRONG_SOFTWARE] } });
    const result = runCli(argsFor({ receipt: receiptPath('receipt-software-v1'), policy }));
    expect(result.status).toBe(1);
    expect(verdictOf(result).code).toBe('MEASUREMENT_NOT_ALLOWED');
  });

  it('refuses a receipt from an issuer the policy does not pin', () => {
    const result = runCli(argsFor({ policy: policyFile({ issuers: ['dpl-deadbeef'] }) }));
    expect(result.status).toBe(1);
    expect(verdictOf(result).code).toBe('ISSUER_NOT_ALLOWED');
  });

  it('refuses a receipt from an instance the policy does not pin', () => {
    const result = runCli(argsFor({ policy: policyFile({ instances: ['cvm-i-deadbeef'] }) }));
    expect(result.status).toBe(1);
    expect(verdictOf(result).code).toBe('INSTANCE_NOT_ALLOWED');
  });

  it('refuses a key the policy pins but the manifest does not declare', () => {
    const other = { kid: 'f'.repeat(64), alg: 'Ed25519', publicKey: PUBLIC_KEY };
    const result = runCli(argsFor({ manifest: manifestFile({ keys: [other] }) }));
    expect(result.status).toBe(1);
    expect(verdictOf(result).code).toBe('MANIFEST_KEY_NOT_PINNED');
  });

  it('refuses a manifest whose declared key is not the key the policy pinned', () => {
    const result = runCli(argsFor({ policy: policyFile({ keys: { [KID]: OTHER_KEY } }) }));
    expect(result.status).toBe(1);
    expect(verdictOf(result).code).toBe('MANIFEST_KEY_NOT_PINNED');
  });

  it('refuses a receipt signed with a key the policy names no pin for', () => {
    const result = runCli(argsFor({ policy: policyFile({ keys: { ['a'.repeat(64)]: PUBLIC_KEY } }) }));
    expect(result.status).toBe(1);
    expect(verdictOf(result).code).toBe('MANIFEST_KEY_NOT_PINNED');
  });

  it('refuses a manifest that is not a deployment manifest', () => {
    const result = runCli(argsFor({ manifest: written('manifest.json', JSON.stringify({ iss: ISSUER })) }));
    expect(result.status).toBe(1);
    expect(verdictOf(result).code).toBe('BAD_MANIFEST');
  });

  it('refuses a receipt that answers a different challenge', () => {
    const result = runCli(argsFor({ nonce: '00112233445566778899aabbccddeeff' }));
    expect(result.status).toBe(1);
    expect(verdictOf(result).code).toBe('NONCE_MISMATCH');
  });

  it('refuses a receipt whose request digest is not the one handed over', () => {
    const result = runCli(argsFor({ requestDigest: '0'.repeat(64) }));
    expect(result.status).toBe(1);
    expect(verdictOf(result).code).toBe('REQUEST_HASH_MISMATCH');
  });

  it('refuses a receipt the policy window has closed on, and closes on the clock it was given', () => {
    const late = new Date((VALID.payload.iat + 3600) * 1000).toISOString();
    const result = runCli(argsFor({ now: late }));
    expect(result.status).toBe(1);
    expect(verdictOf(result).code).toBe('STALE_RECEIPT');
  });

  it('refuses a clock the flag hands in a scale the verifier does not read', () => {
    // Both directions of one argument, met at the operator's entry. `--now` is parsed into
    // milliseconds, so a date at the epoch arrives as a reading below the span the windows weigh
    // stamps in and a date a century past the four-byte counter arrives above it: each is refused by
    // name, for the reading, and neither is a word about the receipt. The third call hands the flag a
    // date inside the span, one hour past the stamp the receipt carries, and is answered about the
    // receipt instead: that is what shows the guard answers the scale rather than refusing the flag.
    const epoch = runCli(argsFor({ now: '1970-01-01T00:00:00.000Z' }));
    expect(epoch.status).toBe(1);
    expect(verdictOf(epoch).code).toBe('CLIENT_CLOCK_OUT_OF_RANGE');
    const farFuture = runCli(argsFor({ now: '2200-01-01T00:00:00.000Z' }));
    expect(farFuture.status).toBe(1);
    expect(verdictOf(farFuture).code).toBe('CLIENT_CLOCK_OUT_OF_RANGE');
    const inBand = runCli(argsFor({ now: new Date((VALID.payload.iat + 3600) * 1000).toISOString() }));
    expect(inBand.status).toBe(1);
    expect(verdictOf(inBand).code).toBe('STALE_RECEIPT');
  });

  it('refuses bytes that are not a receipt at all', () => {
    const notAReceipt = written('not-a-receipt.bin', 'these are not a COSE_Sign1 structure');
    const result = runCli(argsFor({ receipt: notAReceipt, responseDigest: RESPONSE_DIGEST }));
    expect(result.status).toBe(1);
    expect(verdictOf(result).code).toBe('MALFORMED_CBOR');
  });

  it('refuses a policy that pins nothing as an input error, not a verdict', () => {
    const empty = written('empty-policy.json', JSON.stringify({ v: 1 }));
    const result = runCli(argsFor({ policy: empty, json: false }));
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('POLICY_NOTHING_PINNED');
  });

  it('asks for the flags that decide the verdict before it reads a receipt', () => {
    const receipt = receiptPath('receipt-valid-v1');
    const noPolicy = runCli(['verify-receipt', receipt, '--manifest', manifestFile(), '--nonce', NONCE]);
    expect(noPolicy.status).toBe(2);
    expect(noPolicy.stderr).toContain('--policy is required');

    const noManifest = runCli(['verify-receipt', receipt, '--policy', policyFile(), '--nonce', NONCE]);
    expect(noManifest.status).toBe(2);
    expect(noManifest.stderr).toContain('--manifest is required');

    const noNonce = runCli(['verify-receipt', receipt, '--policy', policyFile(), '--manifest', manifestFile()]);
    expect(noNonce.status).toBe(2);
    expect(noNonce.stderr).toContain('--nonce is required');
  });

  it('asks for a digest or the bytes on each side of the conversation', () => {
    const noRequest = runCli([
      'verify-receipt', receiptPath('receipt-valid-v1'), '--policy', policyFile(), '--manifest', manifestFile(),
      '--nonce', NONCE, '--response-hash', RESPONSE_DIGEST,
    ]);
    expect(noRequest.status).toBe(2);
    expect(noRequest.stderr).toContain('one of --request-body or --request-hash is required');

    const noResponse = runCli([
      'verify-receipt', receiptPath('receipt-valid-v1'), '--policy', policyFile(), '--manifest', manifestFile(),
      '--nonce', NONCE, '--request-hash', REQUEST_DIGEST,
    ]);
    expect(noResponse.status).toBe(2);
    expect(noResponse.stderr).toContain('one of --response-body or --response-hash is required');
  });

  it('hashes the bytes it was handed rather than trusting a written digest', () => {
    const requestBody = written('request-body.json', '{"model":"some other request"}');
    const result = runCli(argsFor({ requestBody, json: false }));
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('REQUEST_HASH_MISMATCH');
    expect(result.stderr).toContain('the request that was sent');
  });

  it('refuses a hex argument that is not whole bytes or not the width it names', () => {
    const narrowDigest = runCli(argsFor({ requestDigest: 'abcd' }));
    expect(narrowDigest.status).toBe(2);
    expect(narrowDigest.stderr).toContain('--request-hash must be 64 hex digits');

    const notHex = runCli(argsFor({ requestDigest: 'zz' }));
    expect(notHex.status).toBe(2);
    expect(notHex.stderr).toContain('--request-hash must be a hex string of whole bytes');

    const oddNonce = runCli(argsFor({ nonce: 'abc' }));
    expect(oddNonce.status).toBe(2);
    expect(oddNonce.stderr).toContain('--nonce must be a hex string of whole bytes');
  });

  it('refuses an unreadable receipt path and a second positional', () => {
    const missing = runCli(argsFor({ receipt: join(tempDir, 'nope.cbor') }));
    expect(missing.status).toBe(2);
    expect(missing.stderr).toContain('cannot read receipt');

    const tooMany = runCli(['verify-receipt', 'a.cbor', 'b.cbor']);
    expect(tooMany.status).toBe(2);
    expect(tooMany.stderr).toContain("expected exactly one argument: 'verify-receipt <receipt>'");
  });

  it('adds no exit code to the ones the tool already uses', () => {
    const verified = runCli(argsFor({})).status;
    const refused = runCli(argsFor({ nonce: '00112233445566778899aabbccddeeff' })).status;
    const usage = runCli(['verify-receipt']).status;
    expect([verified, refused, usage]).toEqual([0, 1, 2]);
  });

  it('names the command in help and in the unknown-command refusal', () => {
    const help = runCli(['--help']);
    expect(help.stdout).toContain('ashaveri verify-receipt <receipt>');
    expect(help.stdout).toContain('--response-body <file>');
    expect(help.stdout).toContain('--manifest <file>');
    const unknown = runCli(['frobnicate']);
    expect(unknown.status).toBe(2);
    expect(unknown.stderr).toContain('verify-receipt');
  });

  /**
   * The material a policy's anchor demand is answered out of.
   *
   * `verify-receipt` is the one command line that runs the client, so it is the one place a policy stating
   * `minAnchorSlotsWeighed` can be handed what it asks about. Two documents are signed here by a generated vendor
   * whose root the run pins: one whose own window reaches the instant the receipt claims, and one whose window
   * closed before it. The receipt states both as `held`, at `col` and at `val`, so the three readings of the
   * demand are three command lines over one document rather than three documents whose other claims a reader would
   * have to compare. Nothing here reaches a network, and both documents are generated rather than taken from a
   * published corpus, because the case needs a vendor it controls, whose root the run pins, and two window edges
   * it places on either side of the one instant the receipt claims.
   */
  describe('the anchor material a policy demands', () => {
    const FMSPC = '00906e1b0d00';
    const TCB_DATE = '2025-06-01T00:00:00Z';
    const VENDOR = testVendor({
      notBefore: secondsOf('2020-01-01T00:00:00.000Z'),
      notAfter: secondsOf('2035-01-01T00:00:00.000Z'),
    });

    /** One TCB Info statement, signed, standing from `issueDate` up to `nextUpdate`. */
    function signedStatement(issueDate: string, nextUpdate: string): Uint8Array {
      return signedDocument(
        tcbInfo({
          fmspc: FMSPC,
          issueDate,
          nextUpdate,
          levels: [{ tcbDate: TCB_DATE, tcbStatus: 'UpToDate' }],
        }),
        VENDOR,
      );
    }

    /** The same spelling of an instant the report prints, so a row and a case read one number the same way. */
    const isoOf = (seconds: number): string => new Date(seconds * 1000).toISOString();

    /** The instant the receipt claims is `iat`, so the standing document is built around it. */
    const IAT = MARKED.payload.iat;
    const STANDING = signedStatement('2025-01-01T00:00:00Z', '2027-01-01T00:00:00Z');
    const RETIRED = signedStatement('2024-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
    const STANDING_PATH = written('standing-tcb-info.jws', Buffer.from(STANDING));
    const RETIRED_PATH = written('retired-tcb-info.jws', Buffer.from(RETIRED));
    const ROOT_PATH = written('anchor-intel-root.der', Buffer.from(VENDOR.rootDer));
    const STANDING_DIGEST = toHex(hashRequest(STANDING));
    const RETIRED_DIGEST = toHex(hashRequest(RETIRED));
    const STANDING_FROM = Math.floor(Date.parse('2025-01-01T00:00:00Z') / 1000);
    const STANDING_UNTIL = Math.floor(Date.parse('2027-01-01T00:00:00Z') / 1000);
    const RETIRED_FROM = Math.floor(Date.parse('2024-01-01T00:00:00Z') / 1000);
    const RETIRED_UNTIL = Math.floor(Date.parse('2026-01-01T00:00:00Z') / 1000);

    /** The receipt whose two anchor slots state those two documents, and the body its marking attests. */
    const heldReceipt = written(
      'held-anchor.cbor',
      Buffer.from(stampedReceiptBytes(ATTESTED_MARKING, { collateral: STANDING, validity: RETIRED })),
    );
    const responseBytes = markingBody('buffered-member');

    /** The four flags that say what one slot's bytes are, as a customer spells them, plus the root. */
    function designation(slot: string): string[] {
      return [
        `--collateral-origin=${slot}=intel-tcb-info`,
        `--collateral-platform=${slot}=tdx`,
        `--collateral-cpu-type=${slot}=${FMSPC}`,
        `--collateral-level=${slot}=tcb-date=${TCB_DATE}`,
      ];
    }

    const demandedOne = policyFile({ minAnchorSlotsWeighed: 1 });
    const demandedTwo = policyFile({ minAnchorSlotsWeighed: 2 });

    it('answers a policy demanding weighed anchor material out of the file it is handed', () => {
      const result = runCli(argsFor({
        receipt: heldReceipt,
        policy: demandedOne,
        responseBody: responseBytes,
        extra: [`--anchor-file=col=${STANDING_PATH}`, `--intel-root=${ROOT_PATH}`, ...designation('col')],
      }));
      expect(result.stderr).toBe('');
      expect(result.status, String(result.stderr)).toBe(0);
      const out = verdictOf(result);
      expect(out.ok).toBe(true);
      expect(out.anchorMaterialNamed).toBe(true);
      expect(out.anchorMaterial).toEqual([
        {
          flag: '--anchor-file',
          slot: 'col',
          file: STANDING_PATH,
          chain: null,
          statedDigest: STANDING_DIGEST,
          resolvedDigest: STANDING_DIGEST,
          reached: true,
          signature: 'established',
          window: { from: STANDING_FROM, until: STANDING_UNTIL },
          rootDigest: VENDOR.rootDigest,
          state: 'stale',
          refusalCode: 'COLLATERAL_NOT_OBSERVED',
          appraisalAt: IAT,
          question: { origin: 'intel-tcb-info', platform: 'tdx', cpuType: FMSPC, level: `tcb-date=${TCB_DATE}` },
        },
      ]);
      // The same verdict in words, naming the flag, the slot, both digests, the root and the instant.
      const human = runCli(argsFor({
        receipt: heldReceipt,
        policy: demandedOne,
        responseBody: responseBytes,
        json: false,
        extra: [`--anchor-file=col=${STANDING_PATH}`, `--intel-root=${ROOT_PATH}`, ...designation('col')],
      }));
      expect(human.status).toBe(0);
      expect(human.stdout).toContain(`  anchor file:      --anchor-file col=${STANDING_PATH} for the 'col' slot, and --anchor-chain named no header for it`);
      expect(human.stdout).toContain(`  anchor digests:   the 'col' slot states ${STANDING_DIGEST} and these bytes hash to ${STANDING_DIGEST}, the same object`);
      expect(human.stdout).toContain(`  anchor standing:  established (the appraisal answered stale, COLLATERAL_NOT_OBSERVED) under the pinned root ${VENDOR.rootDigest}, standing ${String(STANDING_FROM)} (${isoOf(STANDING_FROM)}) up to ${String(STANDING_UNTIL)} (${isoOf(STANDING_UNTIL)}), weighed at ${String(IAT)} (${isoOf(IAT)})`);
      expect(human.stdout).toContain(`  anchor question:  col: origin intel-tcb-info, platform tdx, cpu type ${FMSPC}, level tcb-date=${TCB_DATE}, roots 1 handed`);
      expect(human.stdout).toContain('  anchor roots:     ');
    });

    it('answers the same demand as unreached when no flag names a slot', () => {
      const result = runCli(argsFor({ receipt: heldReceipt, policy: demandedOne, responseBody: responseBytes }));
      expect(result.status).toBe(1);
      const out = verdictOf(result);
      expect(out.code).toBe('ANCHOR_MATERIAL_UNREACHED');
      expect(out.message).toContain(`the collateral slot states the digest ${STANDING_DIGEST} and this run was handed no reading for it`);
      // The absence is reported where a run handed roots and no slot to use them on, rather than left for the
      // reader to work out that the trust they named decided nothing.
      const rootsOnly = runCli(argsFor({
        receipt: heldReceipt,
        responseBody: responseBytes,
        json: false,
        extra: [`--intel-root=${ROOT_PATH}`, ...designation('col')],
      }));
      expect(rootsOnly.status).toBe(0);
      expect(rootsOnly.stdout).toContain(`no --anchor-file was handed, so no held slot's material was reached and no appraisal ran`);
      expect(rootsOnly.stdout).toContain('1 --intel-root file(s) named here were consulted by nothing');
      expect(rootsOnly.stdout).toContain('  anchor material:  ');
    });

    it('refuses the demand when the handed document no longer stands at the instant the receipt claims', () => {
      const result = runCli(argsFor({
        receipt: heldReceipt,
        policy: demandedTwo,
        responseBody: responseBytes,
        extra: [
          `--anchor-file=col=${STANDING_PATH}`,
          `--anchor-file=val=${RETIRED_PATH}`,
          `--intel-root=${ROOT_PATH}`,
          ...designation('col'),
          ...designation('val'),
        ],
      }));
      expect(result.status).toBe(1);
      const out = verdictOf(result);
      expect(out.code).toBe('ANCHOR_MATERIAL_NOT_STANDING');
      // Both slots were reached and both hash to what their slot states, so the refusal cannot be about material
      // nobody can resolve: it is the retired document's own window that does not hold at the claimed instant.
      expect(out.message).not.toContain('no reading for it');
      expect(out.message).toContain(`the validity slot's material (${RETIRED_DIGEST}) stands from ${String(RETIRED_FROM)} up to but not including ${String(RETIRED_UNTIL)} and the instant asked is ${String(IAT)}, which is outside it`);
    });

    it('refuses a chain named for a slot no file was named for, and a slot the receipt states no material about', () => {
      const chainAlone = runCli(argsFor({
        receipt: heldReceipt,
        policy: demandedOne,
        responseBody: responseBytes,
        json: false,
        extra: [`--anchor-chain=val=${RETIRED_PATH}`],
      }));
      expect(chainAlone.status).toBe(2);
      expect(chainAlone.stderr).toContain("--anchor-chain names the 'val' slot and --anchor-file names no document for it");

      const unaskedSlot = runCli(argsFor({
        receipt: receiptPath('receipt-valid-v1'),
        policy: policyFile({ minAnchorSlotsWeighed: 1 }),
        extra: [`--anchor-file=col=${STANDING_PATH}`, `--intel-root=${ROOT_PATH}`, ...designation('col')],
      }));
      expect(unaskedSlot.status).toBe(2);
      expect(unaskedSlot.stderr).toContain("--anchor-file names the 'col' slot, which this receipt states as an absence (not-taken-in:");
    });
  });

  /**
   * The bound a policy demands of a stamp's source, weighed against what the receipt itself discloses.
   *
   * Nothing in these runs states a source: the command is handed a receipt, a policy and the document's
   * own digests, and the figures behind the refusal or the printed qualification come out of the signed
   * payload. The published pair does the rest: `receipt-unmeasured-v1` declares a source that states
   * nobody measured, `receipt-stream-v1` declares one bounded at a second, and the demand of `0` answers
   * neither while the demand of `1` answers only the measured one, which is the difference no flattened
   * reading of the disclosure could produce.
   */
  describe('the bound a policy demands of the source a receipt discloses', () => {
    it('refuses the published unmeasured stamp under a policy that names a demand', () => {
      const result = runCli(argsFor({
        receipt: receiptPath('receipt-unmeasured-v1'),
        policy: policyFile({ maxTimeUncertaintySeconds: 3600 }),
      }));
      expect(result.status).toBe(1);
      const refusal = verdictOf(result);
      expect(refusal.code).toBe('STAMP_SOURCE_TOO_UNCERTAIN');
      expect(String(refusal.message)).toContain('host clock');
      expect(String(refusal.message)).toContain('no measured uncertainty');
    });

    it('prints what the artifact states and passes the same bytes under a policy that names none', () => {
      const human = runCli(argsFor({
        receipt: receiptPath('receipt-unmeasured-v1'),
        json: false,
      }));
      expect(human.status, human.stdout).toBe(0);
      expect(human.stdout).toContain(
        "  stamp source:     'host clock' declares no measured bound on its readings",
      );
      expect(human.stdout).toContain('is not a bound of zero');
      const machine = verdictOf(runCli(argsFor({ receipt: receiptPath('receipt-unmeasured-v1') })));
      expect(machine.stampSource).toMatchObject({ name: 'host clock', uncertaintySeconds: null });
      expect(String((machine.stampSource as { statement: string }).statement)).toContain('not a bound of zero');
    });

    it('weighs the published measured stamp at the demand its own bound answers, and one notch tighter', () => {
      const met = runCli(argsFor({
        receipt: receiptPath('receipt-stream-v1'),
        policy: policyFile({ maxTimeUncertaintySeconds: 1 }),
        json: false,
      }));
      expect(met.status, met.stdout).toBe(0);
      expect(met.stdout).toContain("  stamp source:     'ptp-disciplined host clock' declares its readings can stand up to 1 s");
      const refused = runCli(argsFor({
        receipt: receiptPath('receipt-stream-v1'),
        policy: policyFile({ maxTimeUncertaintySeconds: 0 }),
      }));
      expect(refused.status).toBe(1);
      const refusal = verdictOf(refused);
      expect(refusal.code).toBe('STAMP_SOURCE_TOO_UNCERTAIN');
      expect(String(refusal.message)).toContain('can stand 1 seconds');
    });

    it('says which demand the run weighed, and does not print the same line under none', () => {
      // One measured receipt, two policies: the one naming no demand and the one whose demand of a
      // second the receipt meets. The disclosure is the same in both, so what separates the runs is
      // what this run did with the figure, weighed or asked to weigh nothing, and a report that
      // prints the same sentence for both passes over the one policy figure it silently skipped,
      // while printing both age windows and a `not pinned:` row for every omitted pin.
      const stampLine = (out: string): string =>
        out.split('\n').find((one) => one.startsWith('  stamp source:')) ?? '';
      const noDemand = runCli(argsFor({ receipt: receiptPath('receipt-stream-v1'), json: false }));
      expect(noDemand.status, noDemand.stdout).toBe(0);
      const met = runCli(argsFor({
        receipt: receiptPath('receipt-stream-v1'),
        policy: policyFile({ maxTimeUncertaintySeconds: 1 }),
        json: false,
      }));
      expect(met.status, met.stdout).toBe(0);
      const unweighed = stampLine(noDemand.stdout);
      const weighed = stampLine(met.stdout);
      expect(unweighed).not.toBe('');
      expect(weighed).not.toBe('');
      expect(weighed).not.toBe(unweighed);
      expect(unweighed).toContain('no maxTimeUncertaintySeconds named by this policy, so this run weighed nothing against it');
      expect(weighed).toContain('weighed here against the 1 s this policy demands, and met');
      // The JSON rendering carries the shared sentence, so a port reads the same answer it prints.
      const jsonNo = verdictOf(runCli(argsFor({ receipt: receiptPath('receipt-stream-v1') })));
      expect(String((jsonNo.stampSource as { statement: string }).statement)).toContain(
        'no maxTimeUncertaintySeconds named by this policy, so this run weighed nothing against it',
      );
      const jsonMet = verdictOf(runCli(argsFor({
        receipt: receiptPath('receipt-stream-v1'),
        policy: policyFile({ maxTimeUncertaintySeconds: 1 }),
      })));
      expect(String((jsonMet.stampSource as { statement: string }).statement)).toContain(
        'weighed here against the 1 s this policy demands, and met',
      );
    });
  });
});
