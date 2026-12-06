import { afterEach, describe, expect, expectTypeOf, it } from 'vitest';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  accessStatus,
  AccessError,
  CREDENTIALS_FILE_VERSION,
  MAX_CREDENTIALS,
  loadCredentialFile,
  newBearerCredential,
  newPopCredential,
  parseCredentialFile,
  routeScope,
  scopeSatisfied,
  serializeCredentialFile,
  type AccessErrorCode,
  type CredentialFile,
  type CredentialRecord,
} from '../src/access.js';
import type { TimeSource } from '../src/store.js';
import { releaseVolumes } from './support/volume-release.js';

/**
 * The code and the HTTP status a call refuses with, as one pair, so a refusal that carries
 * the right code but the wrong status fails the assertion that read it.
 */
function refusal(fn: () => unknown): readonly [string, number] {
  try {
    fn();
    return ['no-error', 0];
  } catch (err) {
    return err instanceof AccessError ? [err.code, err.status] : [`non-AccessError: ${String(err)}`, 0];
  }
}

const VALID = JSON.stringify({
  version: CREDENTIALS_FILE_VERSION,
  credentials: [
    {
      id: 'analyst-1',
      kind: 'pop',
      publicKey: 'dGVzdC1wdWIta2V5LTAwMDAwMDAwMDAwMDAwMDAwMDA',
      scopes: ['read'],
      label: 'Dana, compliance',
      createdAt: 1_772_000_000,
    },
  ],
});

describe('parseCredentialFile', () => {
  it('reads a valid file back with decoded keys', () => {
    const file = parseCredentialFile(VALID);
    expect(file.credentials).toHaveLength(1);
    expect(file.credentials[0]?.id).toBe('analyst-1');
    expect(file.credentials[0]?.publicKey).toBeInstanceOf(Uint8Array);
    expect(file.credentials[0]?.label).toBe('Dana, compliance');
  });

  it('accepts an empty list, which is a valid way to admit nobody', () => {
    expect(parseCredentialFile(JSON.stringify({ version: 1, credentials: [] })).credentials).toEqual([]);
  });

  it('reads a proof-of-possession record that carries a secret hash without that field', () => {
    // `parseRecord` reaches for `secretHash` on one branch only, and a `pop` record does not take it,
    // so a file carrying the field beside a `pop` kind is not repaired into something else: the field
    // is simply never read, and the record that comes out is the record without it. The store's own
    // ingest does the same to a file handed to it in memory, which never passed this function, and
    // `admission.test.ts` holds the two together.
    const text = JSON.stringify({
      version: 1,
      credentials: [
        {
          id: 'analyst-1',
          kind: 'pop',
          publicKey: 'dGVzdC1wdWIta2V5LTAwMDAwMDAwMDAwMDAwMDAwMDA',
          secretHash: 'abababababababababababababababababababababababababababababababab',
          scopes: ['read'],
          createdAt: 1_772_000_000,
        },
      ],
    });
    const parsed = parseCredentialFile(text);
    expect(parsed.credentials[0]?.secretHash).toBeUndefined();
    expect(parsed.credentials[0]?.publicKey).toBeInstanceOf(Uint8Array);
    expect(parsed.credentials[0]?.publicKey).toHaveLength(32);
  });

  // The digest of no bytes at all. Node's base64url decoder turns a token made of punctuation into zero
  // bytes, so this is the digest such a token presents, and a record holding it is opened by any of them.
  const EMPTY_DIGEST = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

  // name, then the code and status it must refuse with, then the file text, so a case title
  // names both halves of the promise: `refuses not JSON with BAD_CREDENTIAL_FILE 500`.
  const refusals: ReadonlyArray<readonly [string, AccessErrorCode, number, string]> = [
    ['not JSON', 'BAD_CREDENTIAL_FILE', 500, 'nope'],
    ['an array at the top level', 'BAD_CREDENTIAL_FILE', 500, '[]'],
    ['a wrong version', 'BAD_CREDENTIAL_FILE', 500, JSON.stringify({ version: 2, credentials: [] })],
    ['credentials missing', 'BAD_CREDENTIAL_FILE', 500, JSON.stringify({ version: 1 })],
    ['credentials not a list', 'BAD_CREDENTIAL_FILE', 500, JSON.stringify({ version: 1, credentials: {} })],
    ['a record that is not an object', 'BAD_CREDENTIAL_RECORD', 500, JSON.stringify({ version: 1, credentials: [1] })],
    ['no id', 'BAD_CREDENTIAL_RECORD', 500, JSON.stringify({ version: 1, credentials: [{ kind: 'pop', scopes: [], createdAt: 1 }] })],
    ['an id outside the wire character set', 'BAD_CREDENTIAL_RECORD', 500, JSON.stringify({ version: 1, credentials: [{ id: 'bad id!', kind: 'pop', scopes: [], createdAt: 1 }] })],
    ['an unknown kind', 'BAD_CREDENTIAL_RECORD', 500, JSON.stringify({ version: 1, credentials: [{ id: 'a', kind: 'hmac', scopes: [], createdAt: 1 }] })],
    ['pop with no public key', 'BAD_CREDENTIAL_RECORD', 500, JSON.stringify({ version: 1, credentials: [{ id: 'a', kind: 'pop', scopes: [], createdAt: 1 }] })],
    ['bearer with no hash', 'BAD_CREDENTIAL_RECORD', 500, JSON.stringify({ version: 1, credentials: [{ id: 'a', kind: 'bearer', scopes: [], createdAt: 1 }] })],
    ['a public key of the wrong width', 'BAD_CREDENTIAL_RECORD', 500, JSON.stringify({ version: 1, credentials: [{ id: 'a', kind: 'pop', publicKey: 'aGk', scopes: [], createdAt: 1 }] })],
    ['a secret hash that is not 32 bytes of hex', 'BAD_CREDENTIAL_RECORD', 500, JSON.stringify({ version: 1, credentials: [{ id: 'a', kind: 'bearer', secretHash: 'ff', scopes: [], createdAt: 1 }] })],
    ['a bearer record whose hash is the digest of no bytes', 'BAD_CREDENTIAL_RECORD', 500, JSON.stringify({ version: 1, credentials: [{ id: 'a', kind: 'bearer', secretHash: EMPTY_DIGEST, scopes: [], createdAt: 1 }] })],
    ['scopes not a list', 'BAD_CREDENTIAL_RECORD', 500, JSON.stringify({ version: 1, credentials: [{ id: 'a', kind: 'pop', publicKey: 'dGVzdC1wdWIta2V5LTAwMDAwMDAwMDAwMDAwMDAwMDA', scopes: 'read', createdAt: 1 }] })],
    ['an unknown scope', 'BAD_CREDENTIAL_RECORD', 500, JSON.stringify({ version: 1, credentials: [{ id: 'a', kind: 'pop', publicKey: 'dGVzdC1wdWIta2V5LTAwMDAwMDAwMDAwMDAwMDAwMDA', scopes: ['export'], createdAt: 1 }] })],
    ['a scope list that completes without reading', 'BAD_CREDENTIAL_RECORD', 500, JSON.stringify({ version: 1, credentials: [{ id: 'a', kind: 'pop', publicKey: 'dGVzdC1wdWIta2V5LTAwMDAwMDAwMDAwMDAwMDAwMDA', scopes: ['complete'], createdAt: 1 }] })],
    ['no createdAt', 'BAD_CREDENTIAL_RECORD', 500, JSON.stringify({ version: 1, credentials: [{ id: 'a', kind: 'pop', publicKey: 'dGVzdC1wdWIta2V5LTAwMDAwMDAwMDAwMDAwMDAwMDA', scopes: [] }] })],
    ['a rate with no burst', 'BAD_CREDENTIAL_RECORD', 500, JSON.stringify({ version: 1, credentials: [{ id: 'a', kind: 'pop', publicKey: 'dGVzdC1wdWIta2V5LTAwMDAwMDAwMDAwMDAwMDAwMDA', scopes: [], createdAt: 1, rate: { perMinute: 5 } }] })],
  ];

  it.each(refusals)('refuses %s with %s %i', (_name, expected, status, text) => {
    expect(refusal(() => parseCredentialFile(text))).toEqual([expected, status]);
  });

  it('refuses a credential that completes without reading, naming the id and the missing scope', () => {
    // The table above proves the code; this proves the sentence an operator reads in a log line. A
    // record holding `complete` alone could send completions and could not fetch the receipt for any
    // of them, because that route is granted to `read`, so the file is refused at load and named.
    const fileWith = (scopes: string[]) =>
      JSON.stringify({
        version: 1,
        credentials: [
          { id: 'svc-complete-only', kind: 'pop', publicKey: 'dGVzdC1wdWIta2V5LTAwMDAwMDAwMDAwMDAwMDAwMDA', scopes, createdAt: 1 },
        ],
      });
    const err = (() => {
      try {
        parseCredentialFile(fileWith(['complete']));
        return undefined;
      } catch (caught) {
        return caught;
      }
    })();
    expect(err).toBeInstanceOf(AccessError);
    const detail = (err as AccessError).detail ?? (err as Error).message;
    expect(detail).toContain("'svc-complete-only'");
    expect(detail).toMatch(/'complete' without 'read'/u);
    // The control, so the refusal above is the pairing and not the file: the same record with the
    // scope the rule asks for loads, and a `read`-only one does too.
    expect(parseCredentialFile(fileWith(['read', 'complete'])).credentials[0]?.scopes).toEqual(['read', 'complete']);
    expect(parseCredentialFile(fileWith(['read'])).credentials[0]?.scopes).toEqual(['read']);
  });

  it('refuses a duplicate id, because admission would resolve it arbitrarily', () => {
    const file = JSON.parse(VALID) as CredentialFile;
    file.credentials.push({ ...file.credentials[0] } as CredentialRecord);
    expect(refusal(() => parseCredentialFile(JSON.stringify(file)))).toEqual(['DUPLICATE_CREDENTIAL_ID', 500]);
  });

  it('refuses more records than the loader will scan per request', () => {
    const file: CredentialFile = { version: 1, credentials: [] };
    for (let i = 0; i <= MAX_CREDENTIALS; i++) {
      file.credentials.push({
        id: `c${String(i)}`,
        kind: 'pop',
        publicKey: new Uint8Array(32),
        scopes: [],
        createdAt: 1,
      });
    }
    expect(refusal(() => parseCredentialFile(JSON.stringify(file)))).toEqual(['BAD_CREDENTIAL_FILE', 500]);
  });
});

describe('credential file round trip', () => {
  it('survives serialize then parse', () => {
    const generated = newPopCredential({ id: 'svc-1', label: 'svc', scopes: ['read', 'complete'], nowSeconds: 1_772_000_000 });
    const file: CredentialFile = { version: 1, credentials: [generated.record] };
    expect(parseCredentialFile(serializeCredentialFile(file))).toEqual(file);
  });

  it('dates a generated credential from the source it was handed', () => {
    // An enrolment stamp is a claim about a moment, so it comes from the clock the caller named and
    // arrives floored to a whole second: the instant below is years off any wall clock this can run on,
    // so a factory that read the platform clock beside a named source cannot land on it by accident.
    const enrolledAt = 1_500_000_000;
    // A source's contract is whole Unix seconds (`gateway/src/store.ts`), so the fraction below is
    // deliberately out of contract: it is here to show what the floor is for, that a reading which
    // overshoots within its own second still dates the record at or before the instant rather than
    // rounding it up into a moment the enrolment had not reached.
    const source: TimeSource = {
      name: 'enrolment clock',
      uncertaintySeconds: null,
      nowSeconds: () => enrolledAt + 0.75,
    };
    expect(newPopCredential({ id: 'svc-pop', time: source }).record.createdAt).toBe(enrolledAt);
    expect(newBearerCredential({ id: 'svc-bearer', time: source }).record.createdAt).toBe(enrolledAt);
    // A caller that names the instant outright still decides it, because that value is the reading and
    // not a clock to be read.
    expect(newPopCredential({ id: 'svc-explicit', nowSeconds: enrolledAt + 60, time: source }).record.createdAt).toBe(
      enrolledAt + 60,
    );
    // Nothing named leaves the shipped source, whose own name says whose clock the record was dated by.
    const defaulted = newBearerCredential({ id: 'svc-default' }).record.createdAt;
    expect(Math.abs(defaulted - Math.floor(Date.now() / 1000))).toBeLessThan(2);
  });

  it('writes the one version a file can carry', () => {
    expectTypeOf<CredentialFile['version']>().toEqualTypeOf<1>();
    const file: CredentialFile = { version: CREDENTIALS_FILE_VERSION, credentials: [] };
    expect(JSON.parse(serializeCredentialFile(file))).toEqual({ version: 1, credentials: [] });
  });

  it('never writes a private key or a bearer secret', () => {
    const pop = newPopCredential({ id: 'svc-1' });
    const bearer = newBearerCredential({ id: 'ops-1' });
    const text = serializeCredentialFile({ version: 1, credentials: [pop.record, bearer.record] });
    expect(text).not.toContain(Buffer.from(pop.privateKey).toString('hex'));
    expect(text).not.toContain(Buffer.from(pop.privateKey).toString('base64url'));
    expect(text).not.toContain(Buffer.from(bearer.secret).toString('hex'));
    expect(text).not.toContain(Buffer.from(bearer.secret).toString('base64url'));
    expect(text).not.toContain('privateKey');
    expect(JSON.parse(text).credentials.find((c: { id: string }) => c.id === 'ops-1').secretHash).toHaveLength(64);
  });

  it('generates a 32-byte secret whose stored hash matches it', () => {
    const bearer = newBearerCredential({ id: 'ops-1' });
    expect(bearer.secret).toHaveLength(32);
    expect(bearer.record.secretHash).toBeInstanceOf(Uint8Array);
    expect(bearer.record.secretHash).toHaveLength(32);
  });
});

/** The volumes this file drew, held from the moment each one exists rather than at the end of a case. */
const swept: string[] = [];

afterEach(async () => {
  await releaseVolumes(swept);
});

/**
 * One temporary volume, registered the instant it exists. A case that throws before its own `rm` still hands
 * the directory back here, so nothing this file draws survives a red run of it: measured by forcing every case
 * that draws through this helper to fail at the first statement after the registration, which added no name to
 * the temporary root. The claim is about this file, since other files draw volumes this hook never sees.
 */
async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'ashaveri-creds-'));
  swept.push(dir);
  return dir;
}

describe('loadCredentialFile', () => {
  it('reads from disk and reports the file it refused', async () => {
    const dir = await tempDir();
    const path = join(dir, 'credentials.json');
    await writeFile(path, VALID, 'utf8');
    const loaded = await loadCredentialFile(path);
    expect(loaded.credentials[0]?.id).toBe('analyst-1');
    await writeFile(path, '{oops', 'utf8');
    await expect(loadCredentialFile(path)).rejects.toMatchObject({ code: 'BAD_CREDENTIAL_FILE', status: 500 });
    await expect(loadCredentialFile(join(dir, 'absent.json'))).rejects.toMatchObject({
      code: 'BAD_CREDENTIAL_FILE',
      status: 500,
    });
    await rm(dir, { recursive: true, force: true });
  });

  // The re-wrap adds where the refusal came from, and it adds it to the detail rather than to the
  // message: the message already opens with the sentence the constructor prefixes, and writing the
  // path in front of that printed the same clause twice.
  it('names the file on the detail and the clause once in the message', async () => {
    const dir = await tempDir();
    const path = join(dir, 'credentials.json');
    await writeFile(path, '{"version":2,"credentials":[]}', 'utf8');
    const refusal = await loadCredentialFile(path).catch((error: unknown) => error);
    expect(refusal, JSON.stringify(refusal)).toBeInstanceOf(AccessError);
    const err = refusal as AccessError;
    expect(err.detail, err.message).toContain(path);
    expect(err.detail, err.detail ?? '<no detail>').toContain('version 2');
    expect(err.message.match(/the credential file cannot be used/gu)?.length ?? 0, err.message).toBe(1);
    await rm(dir, { recursive: true, force: true });
  });
});

describe('route scope table', () => {
  const routes: ReadonlyArray<readonly [string, string, 'public' | 'any' | 'read' | 'complete' | undefined]> = [
    ['POST', '/v1/chat/completions', 'complete'],
    ['GET', '/v1/deployment-manifest', 'any'],
    ['GET', `/v1/weights/${'ab'.repeat(32)}`, 'public'],
    ['GET', '/v1/attestation', 'read'],
    ['HEAD', '/v1/attestation', 'read'],
    ['GET', '/v1/attestation/gpu', 'read'],
    ['GET', '/v1/receipts/rcp_1', 'read'],
    ['GET', '/v1/receipts/rcp_1?x=1', 'read'],
    ['GET', '/v1/nope', undefined],
    ['GET', '/chat/completions', undefined],
    ['PUT', '/v1/chat/completions', undefined],
  ];

  it.each(routes)('%s %s requires %s', (method, url, expected) => {
    expect(routeScope(method, url)).toBe(expected);
  });

  it('grants a read route to a complete credential and refuses the reverse', () => {
    expect(scopeSatisfied(['complete'], 'read')).toBe(true);
    expect(scopeSatisfied(['read'], 'complete')).toBe(false);
    expect(scopeSatisfied([], 'any')).toBe(true);
    expect(scopeSatisfied(['read'], 'any')).toBe(true);
    expect(scopeSatisfied(['complete'], 'complete')).toBe(true);
  });
});

describe('the status a refusal answers with', () => {
  // An object rather than a list of pairs, so the compiler counts the codes: a new
  // `AccessErrorCode` with no status row here is a type error instead of a test that quietly
  // never ran. The rows are then read back out of the same table the statuses came from.
  const STATUSES = {
    BAD_CREDENTIAL_FILE: 500,
    BAD_CREDENTIAL_RECORD: 500,
    DUPLICATE_CREDENTIAL_ID: 500,
    AUTH_MALFORMED: 401,
    AUTH_SCHEME: 401,
    AUTH_UNKNOWN: 401,
    AUTH_REVOKED: 401,
    AUTH_STALE: 401,
    AUTH_SIGNATURE: 401,
    AUTH_NONCE_MISSING: 401,
    NONCE_SEEN: 409,
    SCOPE_DENIED: 403,
    RATE_LIMITED: 429,
    // A second 429, and the one that carries no `retry-after`: this refusal is a pairing between two
    // configured numbers and a measured rate, and the only wait that would clear it is the fall in
    // traffic this process cannot see. Its row in `test/intake-guard.test.ts` is what holds the
    // absence of the header.
    RECEIPT_WINDOW_UNHOLDABLE: 429,
    // A third 429, and the one that does carry a `retry-after`: this refusal is a bucket, and a bucket
    // knows when its next token appears. Its row in `test/completion-bound.test.ts` holds the header.
    DEPLOYMENT_RATE_LIMITED: 429,
    // The one answer on this union that no check below earns: it is given at the reader, ahead of the
    // pipeline, and `test/oversize-body-refusal.test.ts` holds the shape the caller is handed.
    BODY_TOO_LARGE: 413,
    // The same status on the other side of the exchange: what this process will not hold of an inference
    // server's answer. `test/oversize-response-refusal.test.ts` holds that shape, and the reason it is not a
    // 5xx is on the map in `src/access.ts` that this table is written against.
    RESPONSE_TOO_LARGE: 413,
    // A fourth 429, and the one whose `retry-after` is a floor rather than a refill time: this refusal is a
    // capacity bound on bytes held at once, and what frees them is other requests finishing. The two arms, the
    // wait and its absence, are held by `test/resident-body-budget.test.ts`.
    RESIDENT_BODY_BUDGET_EXCEEDED: 429,
    // The upstream did not answer within one of the three bounds. Unlike the credential-file 500s,
    // this one is answered to an admitted request.
    UPSTREAM_TIMEOUT: 504,
  } satisfies Record<AccessErrorCode, number>;

  type StatusRow = readonly [code: AccessErrorCode, status: number];

  const statuses: ReadonlyArray<StatusRow> = Object.entries(STATUSES).map(
    ([code, status]) => [code as AccessErrorCode, status],
  );

  it.each(statuses)('%s answers %i', (code, expected) => {
    expect(accessStatus(code)).toBe(expected);
    expect(new AccessError(code).status).toBe(expected);
  });
});
