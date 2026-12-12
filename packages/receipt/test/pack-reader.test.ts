import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519';
import { sha256 } from '@noble/hashes/sha2.js';
import { Tag, encode, defaultEncodeOptions, encodedNumber } from 'cbor2';
import { sortCoreDeterministic } from 'cbor2/sorts';
import { cddlRule, memberDeclarations, required } from './cddl.js';
import { ALG_EDDSA, COSE_HEADER_ALG, COSE_HEADER_CONTENT_TYPE, COSE_HEADER_KID } from '../src/cose.js';
import {
  DECLARED_PACK_PROTECTED_LABELS,
  PACK_ATTACHED_MEMBERS,
  PACK_CHAIN_MEMBERS,
  PACK_CONTENT_TYPE,
  PACK_CUSTODY_KEY_MEMBERS,
  PACK_CUSTODY_MEMBERS,
  PACK_DUTY_MEMBERS,
  PACK_ITEM_MEMBERS,
  PACK_MANIFEST_MEMBERS,
  PACK_SPAN_MEMBERS,
  PACK_WINDOW_MEMBERS,
  custodyForSlot,
  decodePack,
  encodePackManifest,
  packRecordDigest,
  packSigStructure,
  resolveAttached,
  signPack as issuerSignsPack,
  verifyPack,
  type PackAttachedObject,
  type PackCustodyEntry,
  type PackVerifyOptions,
} from '../src/pack.js';
import { DUTY_LABEL_REGISTRY_REVISION } from '../src/retention.js';
import { EXPORT_CONTENT_TYPE } from '../src/export.js';
import { sealDeploymentManifest } from '../src/manifest-seal.js';
import { ReceiptError } from '../src/errors.js';
import {
  decodeCanonical,
  encodeCanonical,
  fromBase64Url,
  issueReceipt,
  signingKeyFromSeed,
  toHex,
  type PackItem,
  type PackManifest,
  type ReceiptPayload,
  type SigningKey,
} from '../src/index.js';

/**
 * The pack container, read.
 *
 * `pack.cddl` is the normative statement of the layout and this file holds it against the reader in
 * `src/pack.ts`, in both directions. Which members each closed map declares, which positions the format types
 * as integers, which widths it writes beside a value and which ceiling it gives an id are read out of the CDDL
 * rather than restated here, because a roster typed out in this file would keep passing the day the format
 * gained a position and the reader did not notice. The format's own twin and the specification's prose are held
 * by their suites; what belongs here is the enforcement.
 *
 * Every refusal is reached by editing one position of an honest document and re-sealing it, so the fault a case
 * reports can only be the edit. An unsigned mutant would answer `INVALID_SIGNATURE` for every position in the
 * file and the suite would be measuring the signature instead of the layout. The floating-point sweep is the
 * one case that cannot use the package's canonical writer at all, because that writer has an integer spelling
 * for every whole number and always takes it, so those bytes are produced by the plain one, which keeps the
 * major type a value was given.
 *
 * Every case's bytes are built here rather than through `signPack`, one Map per declared map, signed over the
 * framing `pack.ts` publishes. That is a decision about this suite and not a claim about the package: a refusal
 * checked against the same writer that made the bytes would be measuring one code twice. So the framing is
 * spelled out on its own and held three ways, against `packRecordDigest`, against the writer in
 * `pack-encoder.test.ts`, and against the record images in `packages/fixtures/data/chain-v1.json`, which is what
 * keeps a digest the reader reproduces tied to two other statements rather than to itself.
 */
const packCddlPath = fileURLToPath(new URL('../pack.cddl', import.meta.url));
const vectorsPath = fileURLToPath(new URL('../../fixtures/data/chain-v1.json', import.meta.url));
const specPath = fileURLToPath(new URL('../../../docs/receipt-spec.md', import.meta.url));
const readerSourcePath = fileURLToPath(new URL('../src/pack.ts', import.meta.url));
const CDDL = readFileSync(packCddlPath, 'utf8');

/** The rule one map of this format is, and the roster `pack.ts` claims for it. */
const CLOSED_MAPS: Array<{ rule: string; members: readonly string[]; name: string }> = [
  { rule: 'Ashaveri-Pack-Manifest', members: PACK_MANIFEST_MEMBERS, name: 'PACK_MANIFEST_MEMBERS' },
  { rule: 'PackSpan', members: PACK_SPAN_MEMBERS, name: 'PACK_SPAN_MEMBERS' },
  { rule: 'PackChain', members: PACK_CHAIN_MEMBERS, name: 'PACK_CHAIN_MEMBERS' },
  { rule: 'PackDuty', members: PACK_DUTY_MEMBERS, name: 'PACK_DUTY_MEMBERS' },
  { rule: 'PackItem', members: PACK_ITEM_MEMBERS, name: 'PACK_ITEM_MEMBERS' },
  { rule: 'PackCustody', members: PACK_CUSTODY_MEMBERS, name: 'PACK_CUSTODY_MEMBERS' },
  { rule: 'PackCustodyKey', members: PACK_CUSTODY_KEY_MEMBERS, name: 'PACK_CUSTODY_KEY_MEMBERS' },
  { rule: 'PackWindow', members: PACK_WINDOW_MEMBERS, name: 'PACK_WINDOW_MEMBERS' },
  { rule: 'PackAttached', members: PACK_ATTACHED_MEMBERS, name: 'PACK_ATTACHED_MEMBERS' },
];

/** The text of one map block of `pack.cddl`, with this file named when the rule is not there. */
function packRule(rule: string): string {
  if (!CDDL.includes(`${rule} = {`)) throw new Error(`${rule} is not declared in ${packCddlPath}`);
  return cddlRule(CDDL, rule);
}

/** The members one block declares, and the run stops on a block that names none. */
function packMembers(rule: string): string[] {
  const members = memberDeclarations(packRule(rule)).map((member) => member.name);
  if (members.length === 0) throw new Error(`the ${rule} block declares no members`);
  return members;
}

/** Every rule the file opens as a map, read off the text so a map added later is swept the day it lands. */
function packMapRuleNames(): string[] {
  const names: string[] = [];
  for (const line of CDDL.split('\n')) {
    const found = /^([A-Za-z][A-Za-z0-9_-]*) = \{/u.exec(line);
    if (found) names.push(found[1]!);
  }
  if (names.length === 0) throw new Error(`no map rule is declared in ${packCddlPath}`);
  return names;
}

/** The type expression one member of one rule carries. */
function memberType(rule: string, member: string): string {
  const found = memberDeclarations(packRule(rule)).find((one) => one.name === member);
  return required(found, `${rule}.${member} is declared in no block this reader can find`).type;
}

/** The manifest's members that open another map of the file, and whether as an array of them. */
function nestedRules(): Array<{ member: string; rule: string }> {
  const nested: Array<{ member: string; rule: string }> = [];
  for (const member of memberDeclarations(packRule('Ashaveri-Pack-Manifest'))) {
    const one = /^([A-Z][A-Za-z0-9_-]*)$/u.exec(member.type);
    if (one) {
      nested.push({ member: member.name, rule: one[1]! });
      continue;
    }
    const many = /^\[\+\s+([A-Z][A-Za-z0-9_-]*)\]$/u.exec(member.type) ?? /^\[\*\s+([A-Z][A-Za-z0-9_-]*)\]$/u.exec(member.type);
    if (many) {
      nested.push({ member: member.name, rule: many[1]! });
      continue;
    }
    if (/^(?:int|tstr|bstr|null |"|-?\d+)/u.test(member.type)) continue;
    throw new Error(`${member.name} is declared as "${member.type}", which this reader does not read as one rule`);
  }
  if (nested.length === 0) throw new Error(`the manifest of ${packCddlPath} opens no map`);
  return nested;
}

const INTEGER_TYPE = /^(?:int|-?\d+)$/u;

/**
 * Every position the format types as an integer, with the dotted name a reader of a document uses. Derived from
 * the blocks, so a position arriving in the CDDL reaches the sweep below with no edit here, and the roster is
 * pinned separately as a fact about the file.
 */
function integerPositions(): string[] {
  const byMember = new Map(nestedRules().map((one) => [one.member, one.rule]));
  const positions: string[] = [];
  for (const member of memberDeclarations(packRule('Ashaveri-Pack-Manifest'))) {
    if (INTEGER_TYPE.test(member.type)) {
      positions.push(member.name);
      continue;
    }
    const rule = byMember.get(member.name);
    if (rule === undefined) continue;
    for (const inner of memberDeclarations(packRule(rule))) {
      if (INTEGER_TYPE.test(inner.type)) positions.push(`${member.name}.${inner.name}`);
    }
  }
  if (positions.length === 0) throw new Error(`no position of ${packCddlPath} is typed as an integer`);
  return positions;
}

/** The integer labels one block declares its members by, sign included. */
function integerLabels(block: string): number[] {
  const labels: number[] = [];
  for (const line of block.split('\n').slice(1)) {
    const declaration = line.split(';')[0]!;
    if (declaration.trim() === '') continue;
    const found = /^\s*(-?\d+)\s*:\s*[^,\s][^,]*,?\s*$/u.exec(declaration);
    if (!found) throw new Error(`this reader takes one member per line, labelled by an integer, and cannot read "${declaration.trim()}"`);
    labels.push(Number(found[1]));
  }
  if (labels.length === 0) throw new Error('the block declares no member by integer label');
  return labels;
}

/** The quoted value one integer label carries, which is how a content type is read out of a header. */
function labeledLiteral(block: string, label: number): string {
  const found = new RegExp(`^\\s*${label}\\s*:\\s*"([^"]*)"`, 'mu').exec(block);
  if (!found) throw new Error(`the block carries no quoted value at label ${label}`);
  return found[1]!;
}

/** The width one member's type expression states, or the throw naming what it stated instead. */
function declaredWidth(rule: string, member: string): number {
  const type = memberType(rule, member);
  const found = /^bstr \.size (\d+)$/u.exec(type);
  if (!found) throw new Error(`${rule}.${member} is typed "${type}", which states no fixed width`);
  return Number(found[1]);
}

/** The CDDL's full-line comments as prose, which is what a stranger reading the format actually reads. */
function cddlProse(): string {
  return CDDL.split('\n')
    .filter((line) => line.startsWith(';'))
    .map((line) => line.slice(1))
    .join('\n')
    .replace(/\s+/gu, ' ')
    .trim();
}

const INTEGER_POSITIONS = integerPositions();
const HEADER_BLOCK = packRule('Ashaveri-Pack-Protected-Header');
const ID_RANGE = (() => {
  const type = memberType('PackItem', 'id');
  const found = /^tstr \.size \((\d+)\.\.(\d+)\)$/u.exec(type);
  if (!found) throw new Error(`PackItem.id is typed "${type}", which states no byte range`);
  return { min: Number(found[1]), max: Number(found[2]) };
})();
/**
 * The ceiling one reference's request text carries, read off the layout rather than written beside it: the format
 * states this figure once, in the type expression, and a refusal that bounds a request is only worth what it quotes
 * if the quote came from the file that owns the number.
 */
const REQUEST_RANGE = (() => {
  const type = memberType('PackCustody', 'u');
  const found = /^tstr \.size \((\d+)\.\.(\d+)\)$/u.exec(type);
  if (!found) throw new Error(`PackCustody.u is typed "${type}", which states no byte range`);
  return { min: Number(found[1]), max: Number(found[2]) };
})();
const DIGEST_BYTES = declaredWidth('PackItem', 'prev');
const KID_BYTES = Number(required(/4:\s*bstr \.size (\d+)/u.exec(HEADER_BLOCK)?.[1], 'the signed header declares no kid width'));
const SIGNATURE_BYTES = Number(required(/signature: bstr \.size (\d+)/u.exec(CDDL)?.[1], 'the pack states no signature width'));

/** The positions the manifest fixes at a width, at every level a reader closes. */
const WIDTH_POSITIONS: string[] = [];
/** The name a reader of a document uses for one rule's members, which is the member the manifest calls it by. */
const RULE_AT_POSITION: Record<string, string> = {
  PackItem: 'items.',
  PackCustody: 'custody.',
  PackAttached: 'attached.',
};
for (const rule of packMapRuleNames()) {
  for (const member of memberDeclarations(packRule(rule))) {
    if (!/^bstr \.size \d+$/u.test(member.type)) continue;
    WIDTH_POSITIONS.push(`${RULE_AT_POSITION[rule] ?? ''}${member.name}`);
  }
}

/* The documents every case edits by one position. */

const KEY = signingKeyFromSeed(new Uint8Array(32).fill(11));
const OTHER = signingKeyFromSeed(new Uint8Array(32).fill(12));
const BASE = DUTY_LABEL_REGISTRY_REVISION - 3;
const SPAN_FROM = BASE - 60;
const SPAN_TO = BASE + 3;

/** The three stamps every case below starts from, one second apart as the store chains them. */
const ENTRIES = [
  { id: 'receipt-0', iat: BASE, nonce: 1 },
  { id: 'receipt-1', iat: BASE + 1, nonce: 2 },
  { id: 'receipt-2', iat: BASE + 2, nonce: 3 },
];

function bytesOf(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

/** The receipt payload attested by one item, with only the stamp and a nonce moving per case. */
function receiptPayload(iat: number, nonce: number): ReceiptPayload {
  const digest = sha256(new Uint8Array([nonce]));
  return {
    v: 1,
    iss: 'ashaveri-pack-reader',
    ins: 'cvm-pack-1',
    iat,
    nce: new Uint8Array(16).fill(nonce),
    req: digest,
    res: digest,
    mdl: 'mock-model-1',
    wts: digest,
    meas: { tee: 'software', m: digest },
    att: { d: digest, ts: iat - 60, url: 'https://inference.ashaveri.example/v1/attestation' },
    epk: 0,
    tok: { p: 1, c: 1 },
    mk: { sch: 'none', d: sha256(new Uint8Array(0)) },
    sd: { name: 'host clock', uncertaintySeconds: null },
    cva: {
      collateral: { presence: 'not-taken-in', reason: 'this test took no collateral in' },
      validity: { presence: 'not-taken-in', reason: 'this test recorded no validity context' },
    },
    itm: [{ t: iat, d: digest }],
  };
}

/**
 * A piece of appraisal context a slot can name: the material, a header that may have arrived beside it, and the
 * digests of both, stated the way a deployment that attached the material would state it.
 */
function material(label: string, size = label.length, header: Uint8Array | null = null): PackAttachedObject {
  const bytes = new Uint8Array(size);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = (label.charCodeAt(index % label.length) + index) % 256;
  }
  return { bytes, sha256: sha256(bytes), chain: header, chainSha256: header === null ? null : sha256(header) };
}

/**
 * One reference, stated the way a capture that read the document would state it.
 *
 * Every figure here is one a case can recompute: `b` is the digest of the body handed in, `s` and both ends of `w`
 * are read off the stamp the naming record was chained at, and the origin, the request, the identity and the cache
 * key are the facts a declared origin answers for. A case that wants a reference whose digest disagrees with the
 * slot it names, or whose instant lies outside the band the format states, moves the one member it names.
 */
function reference(item: string, slot: 'col' | 'val', body: Uint8Array, at: number, over: Partial<PackCustodyEntry> = {}): PackCustodyEntry {
  return {
    k: { item, slot },
    o: 'intel-tcb-info',
    u: 'https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00806f050000',
    i: '00806F050000',
    s: at,
    n: null,
    b: sha256(body),
    c: null,
    a: 'embedded',
    w: { from: at - 60, to: at + 60 },
    y: 'intel-tcb-info/tdx/00806F050000/tcb-date=2026-09-01T00:00:00Z',
    ...over,
  };
}

/**
 * A payload whose two anchor slots state the digests the case names. A slot this helper leaves out states
 * `not-taken-in` with a reason, which is the receipt's own statement and owes the pack nothing: an absence is
 * not a digest the container has to carry.
 */
function anchored(iat: number, nonce: number, slots: { col?: Uint8Array; val?: Uint8Array }): ReceiptPayload {
  const digest = sha256(new Uint8Array([nonce]));
  const absent = (which: string) => ({
    presence: 'not-taken-in' as const,
    reason: `this collector never took the ${which} in`,
  });
  return {
    ...receiptPayload(iat, nonce),
    mk: { sch: 'none', d: digest },
    sd: { name: 'host clock', uncertaintySeconds: null },
    cva: {
      collateral: slots.col === undefined ? absent('collateral') : { presence: 'held', sha256: slots.col },
      validity: slots.val === undefined ? absent('validity') : { presence: 'held', sha256: slots.val },
    },
    itm: [{ t: iat, d: digest }],
  };
}

/**
 * The framing of section 5.2, spelled out here independently of `pack.ts`: kind byte, predecessor, the stamp as
 * eight big-endian bytes, the byte length of the id as two big-endian bytes, the id, the receipt bytes. The
 * reader's own digest function is compared against this one and against the published record images below,
 * which is what keeps a chain that closes from being a tautology.
 */
type FrameInput = Pick<PackItem, 'id' | 'iat' | 'prev' | 'receipt'>;

function framingInput(item: FrameInput): Uint8Array {
  const id = bytesOf(item.id);
  const out = new Uint8Array(1 + DIGEST_BYTES + 8 + 2 + id.length + item.receipt.length);
  const view = new DataView(out.buffer, out.byteOffset);
  out[0] = 0;
  out.set(item.prev, 1);
  view.setBigUint64(1 + DIGEST_BYTES, BigInt(item.iat));
  view.setUint16(1 + DIGEST_BYTES + 8, id.length);
  out.set(id, 1 + DIGEST_BYTES + 8 + 2);
  out.set(item.receipt, 1 + DIGEST_BYTES + 8 + 2 + id.length);
  return out;
}

function framedDigest(item: FrameInput): Uint8Array {
  return sha256(framingInput(item));
}

/**
 * Receipts from the package's own writer, chained in the order given from `anchor`. `attest` is the payload
 * each record carries, so a case can chain marked receipts, which changes their bytes and so every digest
 * after them. An entry may name the key that signed it, which is how a chain crosses a rotation: the records
 * of the retired epoch and those of the key that replaced it sit in one run, and each is signed by the key its
 * own header ends up naming.
 */
function chained(
  entries: Iterable<{ id: string; iat: number; nonce: number; key?: SigningKey }>,
  anchor = new Uint8Array(DIGEST_BYTES),
  key: SigningKey = KEY,
  attest: (iat: number, nonce: number) => ReceiptPayload = receiptPayload,
): { items: PackItem[]; anchor: Uint8Array; head: Uint8Array } {
  const items: PackItem[] = [];
  let prev: Uint8Array = anchor;
  for (const entry of entries) {
    const item: PackItem = {
      id: entry.id,
      iat: entry.iat,
      prov: 'fixture',
      prev,
      receipt: issueReceipt(attest(entry.iat, entry.nonce), entry.key ?? key),
    };
    items.push(item);
    prev = framedDigest(item);
  }
  return { items, anchor, head: prev };
}

/** The manifest as the shape the reader returns, honest in every relation the format states. */
function manifestValue(over: Partial<PackManifest> = {}): PackManifest {
  const run = chained(ENTRIES);
  return {
    v: 1,
    at: SPAN_TO,
    prov: 'fixture',
    span: { from: SPAN_FROM, to: SPAN_TO },
    chain: { anchor: run.anchor, head: run.head },
    duty: { art: '19(1)', rev: DUTY_LABEL_REGISTRY_REVISION, required: 3_600, held: SPAN_TO - BASE },
    items: run.items,
    custody: [],
    attached: [],
    ...over,
  };
}

/** The manifest as the CBOR maps the format declares, one Map per map so key order is bytewise. */
function manifestMap(manifest: PackManifest): Map<string, unknown> {
  const item = (one: PackItem): Map<string, unknown> =>
    new Map<string, unknown>([
      ['id', one.id],
      ['iat', one.iat],
      ['prov', one.prov],
      ['prev', one.prev],
      ['receipt', one.receipt],
    ]);
  const custody = (one: PackCustodyEntry): Map<string, unknown> =>
    new Map<string, unknown>([
      ['k', new Map<string, unknown>([['item', one.k.item], ['slot', one.k.slot]])],
      ['o', one.o],
      ['u', one.u],
      ['i', one.i],
      ['s', one.s],
      ['n', one.n],
      ['b', one.b],
      ['c', one.c],
      ['a', one.a],
      ['w', new Map<string, unknown>([['from', one.w.from], ['to', one.w.to]])],
      ['y', one.y],
    ]);
  const attached = (one: PackAttachedObject): Map<string, unknown> =>
    new Map<string, unknown>([
      ['bytes', one.bytes],
      ['sha256', one.sha256],
      ['chain', one.chain],
      ['chain_sha256', one.chainSha256],
    ]);
  return new Map<string, unknown>([
    ['v', manifest.v],
    ['at', manifest.at],
    ['prov', manifest.prov],
    ['span', new Map<string, unknown>([['from', manifest.span.from], ['to', manifest.span.to]])],
    ['chain', new Map<string, unknown>([['anchor', manifest.chain.anchor], ['head', manifest.chain.head]])],
    [
      'duty',
      new Map<string, unknown>([
        ['art', manifest.duty.art],
        ['rev', manifest.duty.rev],
        ['required', manifest.duty.required],
        ['held', manifest.duty.held],
      ]),
    ],
    ['items', manifest.items.map(item)],
    ['custody', manifest.custody.map(custody)],
    ['attached', manifest.attached.map(attached)],
  ]);
}

function packHeader(kid: Uint8Array, contentType: string = PACK_CONTENT_TYPE): Map<number, unknown> {
  return new Map<number, unknown>([
    [COSE_HEADER_ALG, ALG_EDDSA],
    [COSE_HEADER_CONTENT_TYPE, contentType],
    [COSE_HEADER_KID, kid],
  ]);
}

/**
 * A `COSE_Sign1-Pack-COSE`, tagged, signed by `key` over the framing this format publishes. `write` is the
 * encoder, and a case that needs a number to keep the major type it was given passes the plain one.
 */
function seal(
  payloadBytes: Uint8Array,
  key: SigningKey,
  header: Map<unknown, unknown> = packHeader(key.kid),
  unprotected = new Map<unknown, unknown>(),
  write: (value: unknown) => Uint8Array = encodeCanonical,
): Uint8Array {
  const protectedBytes = write(header);
  const signature = ed25519.sign(packSigStructure(protectedBytes, payloadBytes), key.privateKey);
  return write(new Tag(18, [protectedBytes, unprotected, payloadBytes, signature]));
}

/** A pack the issuer signed, from the manifest shape this file builds. */
function signPack(manifest: PackManifest, key: SigningKey = KEY): Uint8Array {
  return seal(encodeCanonical(manifestMap(manifest)), key);
}

/**
 * A span that crosses a key rotation, assembled rather than described: the first `older` receipts are signed by
 * the key a deployment retired inside the window and the rest by the key that replaced it, and the chain is
 * rebuilt over both, so each item's header ends up naming the key that signed it. The envelope is signed by the
 * current key, which is the shape of the honest pack the reader takes one key could not verify.
 */
function rotatedManifest(older: number): PackManifest {
  const run = chained(ENTRIES.map((one, index) => ({ ...one, key: index < older ? OTHER : KEY })));
  return manifestValue({ chain: { anchor: run.anchor, head: run.head }, items: run.items });
}

/**
 * A caller's retained key set, answered by the kid a header names, recording every kid it was asked for so a
 * case can see which side of the container reached it and in what order.
 */
function keySet(keys: readonly SigningKey[]): { resolveKey: (kid: Uint8Array) => Uint8Array | undefined; asked: string[] } {
  const byKid = new Map(keys.map((one) => [toHex(one.kid), one.publicKey]));
  const asked: string[] = [];
  return {
    asked,
    resolveKey: (kid) => {
      const name = toHex(kid);
      asked.push(name);
      return byKid.get(name);
    },
  };
}

/** A resolver that reports its own consultation, which is how an ordering is proved rather than asserted. */
function neverAsked(): (kid: Uint8Array) => Uint8Array | undefined {
  return () => {
    throw new Error('a resolver was consulted for a document this reader should never have opened');
  };
}

/**
 * One fault, which is the edit, with nothing else moved and the signature still good: the payload is decoded
 * back into maps, edited, re-encoded and re-signed, so a case below can only be answered by the rule it broke.
 */
function reSealed(bytes: Uint8Array, mutate: (root: Map<unknown, unknown>) => void, write = encodeCanonical, key: SigningKey = KEY): Uint8Array {
  const root = rootOf(bytes);
  mutate(root);
  return seal(write(root), key, packHeader(key.kid), new Map(), write);
}

/** Bytes with every number written as the major type it was given, which the canonical writer refuses to do. */
function encodeKeepingTypes(value: unknown): Uint8Array {
  return new Uint8Array(encode(value, { ...defaultEncodeOptions, sortKeys: sortCoreDeterministic }));
}

function rootOf(bytes: Uint8Array): Map<unknown, unknown> {
  const root = decodeCanonical(payloadOf(bytes));
  if (!(root instanceof Map)) throw new Error('the document this file builds has no manifest map to edit');
  return root;
}

function elementsOf(bytes: Uint8Array): unknown[] {
  const top = decodeCanonical(bytes);
  const contents = (top as { contents?: unknown }).contents;
  if (!Array.isArray(contents)) throw new Error('the document this file builds is not a four-element envelope');
  return contents;
}

function payloadOf(bytes: Uint8Array): Uint8Array {
  return elementsOf(bytes)[2] as Uint8Array;
}

function child(value: unknown, key: string | number): unknown {
  if (value instanceof Map) return value.get(key);
  if (Array.isArray(value)) return value[Number(key)];
  throw new Error(`${String(key)} is not a member of anything this case edits`);
}

function mapOf(value: unknown, position: string): Map<unknown, unknown> {
  if (!(value instanceof Map)) throw new Error(`${position} is not a map in the document this case builds`);
  return value;
}

function itemOf(root: Map<unknown, unknown>, index: number): Map<unknown, unknown> {
  const items = child(root, 'items');
  const one = Array.isArray(items) ? items[index] : undefined;
  if (!(one instanceof Map)) throw new Error(`the built document carries no item at ${String(index)}`);
  return one;
}

function custodyOf(root: Map<unknown, unknown>, index: number): Map<unknown, unknown> {
  const custody = child(root, 'custody');
  const one = Array.isArray(custody) ? custody[index] : undefined;
  if (!(one instanceof Map)) throw new Error(`the built document carries no custody entry at ${String(index)}`);
  return one;
}

function attachedOf(root: Map<unknown, unknown>, index: number): Map<unknown, unknown> {
  const arm = child(root, 'attached');
  const one = Array.isArray(arm) ? arm[index] : undefined;
  if (!(one instanceof Map)) throw new Error(`the built document carries no attached object at ${String(index)}`);
  return one;
}

function spanOf(root: Map<unknown, unknown>): Map<unknown, unknown> {
  return mapOf(child(root, 'span'), 'span');
}

function dutyOf(root: Map<unknown, unknown>): Map<unknown, unknown> {
  return mapOf(child(root, 'duty'), 'duty');
}

function chainOf(root: Map<unknown, unknown>): Map<unknown, unknown> {
  return mapOf(child(root, 'chain'), 'chain');
}

/** The map one dotted position of the format lives in, so a sweep can reach a position at any depth. */
function holderOf(root: Map<unknown, unknown>, position: string): { map: Map<unknown, unknown>; member: string } {
  const parts = position.split('.');
  if (parts[0] === 'items') {
    return { map: itemOf(root, 0), member: required(parts[1], `the position ${position} names no member of an item`) };
  }
  if (parts[0] === 'custody') {
    return { map: custodyOf(root, 0), member: required(parts[1], `the position ${position} names no member of a reference`) };
  }
  if (parts[0] === 'attached') {
    return { map: attachedOf(root, 0), member: required(parts[1], `the position ${position} names no member of an attached object`) };
  }
  if (parts.length === 1) return { map: root, member: parts[0]! };
  return { map: mapOf(child(root, parts[0]!), parts[0]!), member: required(parts[1], `the position ${position} names no member`) };
}

function thrownBy(fn: () => unknown): unknown {
  try {
    fn();
    return null;
  } catch (err) {
    return err;
  }
}

function codeOf(fn: () => unknown): string {
  const thrown = thrownBy(fn);
  if (thrown instanceof ReceiptError) return thrown.code;
  return thrown instanceof Error ? `UNCODED:${thrown.message}` : `THREW:${String(thrown)}`;
}

/** The code a refusal carries, or the word this file uses when the reader answered nothing. */
function answered(fn: () => unknown): string {
  const thrown = thrownBy(fn);
  return thrown === null ? 'accepted' : thrown instanceof ReceiptError ? thrown.code : `UNCODED:${String(thrown)}`;
}

function fromHex(text: string): Uint8Array {
  const out = new Uint8Array(text.length / 2);
  for (let index = 0; index < out.length; index += 1) {
    out[index] = Number.parseInt(text.slice(index * 2, index * 2 + 2), 16);
  }
  return out;
}

describe('the pack reader and the format it reads', () => {
  it('closes the maps the CDDL closes, at the widths and the ceiling it writes', () => {
    for (const binding of CLOSED_MAPS) {
      expect([...binding.members], `pack.ts's ${binding.name} is not the ${binding.rule} roster`).toEqual(packMembers(binding.rule));
    }
    // Every map of the format, so a map added later cannot arrive unclosed by this reader and unasked of here.
    expect(packMapRuleNames().sort(), 'the maps this reader holds are not every map the format declares').toEqual(
      [...CLOSED_MAPS.map((one) => one.rule), 'Ashaveri-Pack-Protected-Header'].sort(),
    );
    for (const rule of packMapRuleNames()) {
      expect(packRule(rule).includes('...'), `${rule} carries an open member this reader would have to forget`).toBe(false);
    }
    expect(
      [...DECLARED_PACK_PROTECTED_LABELS].sort((a, b) => a - b),
      'the labels the reader closes against are not the header labels the format declares',
    ).toEqual(integerLabels(HEADER_BLOCK).slice().sort((a, b) => a - b));
    expect(labeledLiteral(HEADER_BLOCK, COSE_HEADER_CONTENT_TYPE), 'the content type the reader names is not the one the format declares').toBe(PACK_CONTENT_TYPE);
    expect(PACK_CONTENT_TYPE).toBe('ashaveri/pack');
    expect(DIGEST_BYTES).toBe(32);
    expect(SIGNATURE_BYTES).toBe(64);
    expect(KID_BYTES).toBe(32);
    expect(ID_RANGE).toEqual({ min: 1, max: 65_535 });
    expect(WIDTH_POSITIONS.sort()).toEqual(['anchor', 'attached.sha256', 'custody.b', 'head', 'items.prev']);
    // What the format leaves unclosed, in its own words: the one map a signer fills at will.
    expect(CDDL).toContain('unprotected: { * any => any }');
    expect(cddlProse()).toContain('they are the authority and this file is wrong');
  });

  it('refuses a float at every position the format types as an integer, in a value and in a key alike', () => {
    expect(INTEGER_POSITIONS).toEqual(['v', 'at', 'span.from', 'span.to', 'duty.rev', 'duty.required', 'duty.held', 'items.iat', 'custody.s']);
    // A document with one of every map the sweep reaches: a sealed receipt naming a held slot, the reference that
    // answers for it and the material attached beside it. A sweep over an empty list would report the position the
    // format gained as refused for no reason at all, which is not the fact the case is about. Every held slot of
    // every sealed receipt owes its own reference, so the three receipts that anchor on this material carry three
    // entries and the pack is one the reader accepts before any edit is made to it.
    const swept = material('tcb-info', 24);
    const sweptRun = chained(ENTRIES, new Uint8Array(DIGEST_BYTES), KEY, (iat, nonce) => anchored(iat, nonce, { col: swept.sha256 }));
    const good = signPack(
      manifestValue({
        chain: { anchor: sweptRun.anchor, head: sweptRun.head },
        items: sweptRun.items,
        custody: sweptRun.items.map((one) => reference(one.id, 'col', swept.bytes, one.iat)),
        attached: [swept],
      }),
    );
    for (const position of INTEGER_POSITIONS) {
      for (const [width, floated] of [
        ['half-precision', encodedNumber(2, 'f16')],
        ['single-precision', encodedNumber(2, 'f32')],
        ['double-precision', encodedNumber(2, 'f64')],
        ['negative zero', encodedNumber(-0, 'f16')],
      ] as Array<[string, unknown]>) {
        const bytes = reSealed(good, (root) => {
          const holder = holderOf(root, position);
          holder.map.set(holder.member, floated);
        }, encodeKeepingTypes);
        expect(answered(() => decodePack(bytes)), `${position} written as a ${width} float was accepted`).toBe('PACK_BAD_MANIFEST');
        expect(answered(() => verifyPack(bytes, { publicKey: KEY.publicKey })), `${position} as a ${width} float answered differently once verified`).toBe('PACK_BAD_MANIFEST');
      }
      // The same rule on the path this package's own writer takes, which is the one a value no integer spells
      // uses: a half of the class the canonical encoder can produce, and refused by the same decode.
      expect(
        answered(() => decodePack(reSealed(good, (root) => {
          const holder = holderOf(root, position);
          holder.map.set(holder.member, 1.5);
        }))),
        `${position} of 1.5 was accepted`,
      ).toBe('PACK_BAD_MANIFEST');
      // A key is where the distinction disappears by the time anything could ask which bytes wrote it, so the
      // decode is the last point at which the rule can be enforced at all.
      expect(
        answered(() => decodePack(reSealed(good, (root) => {
          const holder = holderOf(root, position);
          holder.map.set(encodedNumber(7, 'f64'), holder.member);
        }, encodeKeepingTypes))),
        'a float as a map key was accepted',
      ).toBe('PACK_BAD_MANIFEST');
    }
    // A header label written as a float is the same fault at the position the signature hashes, and the shape
    // that reads as a well-formed header to anything looking at the map afterwards: the float `1.0` and the
    // integer `1` are one `Map` slot, so the refusal has to come from the bytes.
    const floatedLabel = new Map<unknown, unknown>([
      [encodedNumber(COSE_HEADER_ALG, 'f16'), ALG_EDDSA],
      [COSE_HEADER_CONTENT_TYPE, PACK_CONTENT_TYPE],
      [COSE_HEADER_KID, KEY.kid],
    ]);
    const floatedHeader = seal(encodeCanonical(manifestMap(manifestValue())), KEY, floatedLabel, new Map(), encodeKeepingTypes);
    const headerThrown = thrownBy(() => decodePack(floatedHeader)) as ReceiptError;
    expect(headerThrown.code).toBe('PACK_BAD_HEADER');
    expect(headerThrown.message).toContain('floating point');
    // The control: the same values as integers, in the same positions, which is what a real pack carries.
    expect(() => decodePack(good)).not.toThrow();
    expect(() => verifyPack(good, { publicKey: KEY.publicKey })).not.toThrow();
  });

  it('refuses a member no map of this version defines, at every level including the signed header', () => {
    const good = signPack(manifestValue());
    // The maps below the manifest's own list are only reached by a document that carries one of each, so the sweep
    // that closes them is run over a pack that has a reference, its key, its window and an attached object. Each of
    // the three sealed receipts anchors on this material, so each owes a reference of its own and the base document
    // is one this reader accepts before any member is added to it.
    const body = material('the material one sealed slot names', 24);
    const entryRun = chained(ENTRIES, new Uint8Array(DIGEST_BYTES), KEY, (iat, nonce) => anchored(iat, nonce, { col: body.sha256 }));
    const withEntry = signPack(
      manifestValue({
        chain: { anchor: entryRun.anchor, head: entryRun.head },
        items: entryRun.items,
        custody: entryRun.items.map((one) => reference(one.id, 'col', body.bytes, one.iat)),
        attached: [body],
      }),
    );
    // Every phrase below is literal text: the reader's message names the position it stopped on and the label it
    // could not read, and this assertion compares that text as it stands.
    const levels: Array<[string, Uint8Array, (root: Map<unknown, unknown>) => void, string]> = [
      ['the manifest', good, (root) => root.set('surprise', 'x'), "manifest carries a member the format does not define: 'surprise'"],
      ['the manifest, carrying the member this version retired', good, (root) => root.set('carried', []), "manifest carries a member the format does not define: 'carried'"],
      ['the span', good, (root) => spanOf(root).set('surprise', 'x'), "span carries a member the format does not define: 'surprise'"],
      ['the chain', good, (root) => chainOf(root).set('surprise', 'x'), "chain carries a member the format does not define: 'surprise'"],
      ['the duty', good, (root) => dutyOf(root).set('met', true), "duty carries a member the format does not define: 'met'"],
      ['an item', good, (root) => itemOf(root, 0).set('surprise', 'x'), "items[0] carries a member the format does not define: 'surprise'"],
      ['a reference', withEntry, (root) => custodyOf(root, 0).set('z', 'x'), "custody[0] carries a member the format does not define: 'z'"],
      ['a reference naming a chain as a member', withEntry, (root) => custodyOf(root, 0).set('chain', bytesOf('the header, whole')), "custody[0] carries a member the format does not define: 'chain'"],
      ['a reference key', withEntry, (root) => mapOf(child(custodyOf(root, 0), 'k'), 'custody[0].k').set('iat', BASE), "custody[0].k carries a member the format does not define: 'iat'"],
      ['a reference window', withEntry, (root) => mapOf(child(custodyOf(root, 0), 'w'), 'custody[0].w').set('met', true), "custody[0].w carries a member the format does not define: 'met'"],
      ['an attached object', withEntry, (root) => attachedOf(root, 0).set('surprise', 'x'), "attached[0] carries a member the format does not define: 'surprise'"],
    ];
    for (const [name, sealed, mutate, phrase] of levels) {
      const bytes = reSealed(sealed, mutate);
      const thrown = thrownBy(() => decodePack(bytes)) as ReceiptError;
      expect(thrown, `an undefined member of ${name} was accepted`).toBeInstanceOf(ReceiptError);
      expect(thrown.message, name).toContain(phrase);
      expect(thrown.code, `${name} answered another code`).toBe('PACK_BAD_MANIFEST');
      expect(answered(() => verifyPack(bytes, { publicKey: KEY.publicKey })), `${name} answered differently once verified`).toBe('PACK_BAD_MANIFEST');
    }
    // The header closes under the stronger of the two reasons: its bytes are hashed into the `Sig_structure`,
    // so a fourth label is an authenticated parameter and a reader that took the three it knows would hand on
    // a document other than the one the issuer signed.
    const fourthLabel = seal(encodeCanonical(manifestMap(manifestValue())), KEY, packHeader(KEY.kid).set(5, 'what'));
    const thrown = thrownBy(() => verifyPack(fourthLabel, { publicKey: KEY.publicKey })) as ReceiptError;
    expect(thrown.code).toBe('PACK_BAD_HEADER');
    expect(thrown.message).toMatch(/does not define: the numeric key 5/u);
  });

  it('names a pack by its content type before it consults a key', () => {
    const payload = encodeCanonical(manifestMap(manifestValue()));
    // The same key signs all four containers, so the `typ` is the only thing that keeps a reader from reporting
    // a pack as an attestation about one response, or a handover as a span, and both documents pass.
    for (const [name, contentType] of [
      ['a receipt', 'ashaveri/receipt'],
      ['an export', EXPORT_CONTENT_TYPE],
      ['a deployment manifest', 'ashaveri/deployment-manifest'],
    ] as const) {
      const bytes = seal(payload, KEY, packHeader(KEY.kid, contentType));
      const thrown = thrownBy(() => verifyPack(bytes, { publicKey: OTHER.publicKey })) as ReceiptError;
      expect(thrown, `${name} was read as a pack`).toBeInstanceOf(ReceiptError);
      expect(thrown.code, `${name} answered another code`).toBe('PACK_BAD_HEADER');
      expect(thrown.message, `${name} did not name its content type`).toContain(`typ=${contentType}`);
    }
    // Before any member of the manifest is read, whatever else the document holds: a payload that is not a
    // manifest at all, under another container's type, is answered as the container it is not.
    expect(codeOf(() => decodePack(seal(encodeCanonical('a receipt payload'), KEY, packHeader(KEY.kid, 'ashaveri/receipt'))))).toBe('PACK_BAD_HEADER');
    // A sealed deployment manifest is the fourth container, reached through its own writer rather than
    // hand-built here, so the sentence about it is about the bytes a reader would actually meet.
    expect((thrownBy(() => verifyPack(sealDeploymentManifest(bytesOf('{"v":1}'), KEY), { publicKey: KEY.publicKey })) as ReceiptError).message).toMatch(/typ=ashaveri\/deployment-manifest/u);
    // The key designation is answered after the type, and the two are different findings: this document is a
    // pack, and the key in the reader's hand is not the one it names.
    expect(codeOf(() => verifyPack(signPack(manifestValue()), { publicKey: OTHER.publicKey }))).toBe('PACK_KID_MISMATCH');
  });

  it('refuses an envelope that is not one, whatever it holds', () => {
    expect(codeOf(() => decodePack(new Uint8Array([0xff])))).toBe('PACK_MALFORMED_CBOR');
    expect((thrownBy(() => decodePack(encodeCanonical([1, 2, 3]))) as ReceiptError).message).toMatch(/tag 18/u);
    const [prot, , payload, signature] = elementsOf(signPack(manifestValue()));
    expect(codeOf(() => decodePack(encodeCanonical(new Tag(18, [prot, new Map(), payload]))))).toBe('NOT_COSE_SIGN1');
    expect(codeOf(() => decodePack(encodeCanonical(new Tag(18, [prot, new Map(), payload, new Uint8Array(SIGNATURE_BYTES - 1)]))))).toBe('NOT_COSE_SIGN1');
    // A four-element envelope whose protected bytes hold no map is answered as a header, not as an envelope:
    // the array and its widths are right, and what fails is the signed header the format declares.
    expect(codeOf(() => decodePack(encodeCanonical(new Tag(18, [new Uint8Array(4), new Map(), payload, signature]))))).toBe('PACK_BAD_HEADER');
    expect(codeOf(() => decodePack(payload as Uint8Array))).toBe('NOT_COSE_SIGN1');
    const algSwapped = packHeader(KEY.kid, PACK_CONTENT_TYPE).set(COSE_HEADER_ALG, -7);
    expect((thrownBy(() => verifyPack(seal(payload as Uint8Array, KEY, algSwapped), { publicKey: KEY.publicKey })) as ReceiptError).message).toMatch(/alg=-7/u);
    // The control, which is the same payload under a header this reader accepts.
    expect(() => verifyPack(seal(payload as Uint8Array, KEY), { publicKey: KEY.publicKey })).not.toThrow();
  });

  it('reads a whole pack and hands back the run and the window as two findings', () => {
    const verifiedPack = verifyPack(signPack(manifestValue()), { publicKey: KEY.publicKey });
    expect(verifiedPack.header.contentType).toBe(PACK_CONTENT_TYPE);
    expect(verifiedPack.manifest.at).toBe(SPAN_TO);
    expect(verifiedPack.manifest.items.map((one) => one.id)).toEqual(['receipt-0', 'receipt-1', 'receipt-2']);
    // The two fields, and the reason they are two: one is established by the walk, the other is the
    // manifest's own claim about the period, and a caller that printed either alone would be saying more than
    // the bytes it holds can carry.
    expect(Object.keys(verifiedPack).sort()).toEqual(['envelope', 'header', 'manifest', 'outcome']);
    expect(Object.keys(verifiedPack.outcome).sort()).toEqual(['ordering', 'span', 'walked']);
    // The ordering field of an honest pack is empty rather than absent, and it is the third field of a
    // three-field shape, so a caller that reads one field as the other still cannot.
    expect(verifiedPack.outcome.ordering).toEqual([]);
    expect(verifiedPack.outcome.span).toBe(verifiedPack.manifest.span);
    expect(verifiedPack.outcome.walked.map((one) => one.item.id)).toEqual(['receipt-0', 'receipt-1', 'receipt-2']);
    for (const one of verifiedPack.outcome.walked) {
      expect(one.receipt.payload.iat).toBe(one.item.iat);
      expect(one.receipt.header.kid).toEqual(verifiedPack.header.kid);
    }
    // Nothing in the report is a conclusion the reader drew: no verdict on the duty, on completeness at the
    // source, or on freshness, and the integers behind those questions come back as they were signed.
    expect(verifiedPack.manifest.duty).toEqual({ art: '19(1)', rev: DUTY_LABEL_REGISTRY_REVISION, required: 3_600, held: SPAN_TO - BASE });
    const printed = JSON.stringify(verifiedPack, (_key, value: unknown) => (value instanceof Uint8Array ? 'bytes' : value)).toLowerCase();
    for (const word of ['"met"', 'requiredseconds', 'heldseconds', 'qualified', 'complete', 'fresh', 'verdict', '"passed"', '"satisfied"']) {
      expect(printed, `the reader's own report carries ${word}`).not.toContain(word);
    }
  });

  it('walks the links and not the array, from either shape of anchor', () => {
    const run = chained(ENTRIES);
    const shuffled = manifestValue({ items: [run.items[2]!, run.items[0]!, run.items[1]!] });
    expect(verifyPack(signPack(shuffled), { publicKey: KEY.publicKey }).outcome.walked.map((one) => one.item.id)).toEqual(['receipt-0', 'receipt-1', 'receipt-2']);
    // A retirement put a seam in front of the run instead of thirty-two zero bytes: the reader starts where the
    // manifest says to and does not have to know which of the two happened.
    const seam = sha256(bytesOf('the seam a trim record carried'));
    const afterRetirement = chained(ENTRIES, seam);
    const retired = manifestValue({ chain: { anchor: afterRetirement.anchor, head: afterRetirement.head }, items: afterRetirement.items });
    expect(() => verifyPack(signPack(retired), { publicKey: KEY.publicKey })).not.toThrow();
    // A run of one item is a whole walk: the item whose `prev` is the anchor is first and the item whose own
    // digest is the head is last, and here they are the same item.
    const single = chained([ENTRIES[0]!]);
    const oneItem = manifestValue({ chain: { anchor: single.anchor, head: single.head }, items: single.items });
    expect(verifyPack(signPack(oneItem), { publicKey: KEY.publicKey }).outcome.walked.map((one) => one.item.id)).toEqual(['receipt-0']);
  });

  it('refuses a gap, a forged close, a fork and an item the walk never reaches', () => {
    const run = chained(ENTRIES);
    const honest = manifestValue();
    // A record lifted out of the middle: what remains is whole by its own digest, and the walk stops short.
    const gap = manifestValue({ items: [run.items[0]!, run.items[2]!] });
    const broken = thrownBy(() => verifyPack(signPack(gap), { publicKey: KEY.publicKey })) as ReceiptError;
    expect(broken.code).toBe('PACK_CHAIN_BROKEN');
    expect(broken.message).toMatch(/stopped at a digest that is not the head/u);
    // The same omission with the hole closed by re-chaining, which is the forgery the signed head exists to
    // defeat: the links are perfect and the run is still short of the endpoint the writer signed.
    const rechained = chained([ENTRIES[0]!, ENTRIES[2]!]);
    expect(codeOf(() => verifyPack(signPack(manifestValue({ items: rechained.items })), { publicKey: KEY.publicKey }))).toBe('PACK_CHAIN_BROKEN');
    // What the signed endpoints cannot reach is the same omission with the head moved to match it, because the
    // reader is not handed a copy of an earlier head to compare against. The run then walks clean, and the
    // report says exactly what it can: a chain that closed, over the window the manifest names.
    const rewritten = manifestValue({ chain: { anchor: rechained.anchor, head: rechained.head }, items: rechained.items });
    const shortened = verifyPack(signPack(rewritten), { publicKey: KEY.publicKey });
    expect(shortened.outcome.walked.map((one) => one.item.id)).toEqual(['receipt-0', 'receipt-2']);
    expect(shortened.outcome.span).toEqual({ from: SPAN_FROM, to: SPAN_TO });
    // Two items claiming one predecessor: the walk would take whichever it met first, so a fork is refused
    // rather than resolved by arrival order.
    const rival: PackItem = { id: 'rival', iat: BASE + 1, prov: 'fixture', prev: run.anchor, receipt: issueReceipt(receiptPayload(BASE + 1, 7), KEY) };
    expect(codeOf(() => verifyPack(signPack(manifestValue({ items: [rival, ...run.items] })), { publicKey: KEY.publicKey }))).toBe('PACK_CHAIN_BROKEN');
    // A receipt parked beside a span it is not part of reaches the head exactly as the honest ones do, because
    // the walk stops where the head is: the count of what it reached is the half with eyes for it.
    const parked: PackItem = { id: 'parked', iat: BASE + 1, prov: 'fixture', prev: sha256(bytesOf('another chain entirely')), receipt: issueReceipt(receiptPayload(BASE + 1, 8), KEY) };
    const unreached = thrownBy(() => verifyPack(signPack(manifestValue({ items: [...run.items, parked] })), { publicKey: KEY.publicKey })) as ReceiptError;
    expect(unreached.code).toBe('PACK_ITEM_UNREACHED');
    expect(unreached.message).toMatch(/parked/u);
    // The control that says those four cases were the edits and nothing else.
    expect(() => verifyPack(signPack(honest), { publicKey: KEY.publicKey })).not.toThrow();
  });

  it('refuses a quantity the format has no kind for, and the contradictions between two signed members', () => {
    const good = signPack(manifestValue());
    const cases: Array<[string, (root: Map<unknown, unknown>) => void, RegExp, string]> = [
      ['a negative assembly stamp', (root) => root.set('at', -1), /no earlier than the epoch/u, 'PACK_BAD_MANIFEST'],
      ['a negative span start', (root) => spanOf(root).set('from', -1), /no earlier than the epoch/u, 'PACK_BAD_MANIFEST'],
      ['a negative span end', (root) => spanOf(root).set('to', -1), /no earlier than the epoch/u, 'PACK_BAD_MANIFEST'],
      ['a negative revision', (root) => dutyOf(root).set('rev', -1), /no earlier than the epoch/u, 'PACK_BAD_MANIFEST'],
      ['a negative period', (root) => dutyOf(root).set('required', -1), /no smaller than zero/u, 'PACK_BAD_MANIFEST'],
      ['a negative figure held', (root) => dutyOf(root).set('held', -1), /no smaller than zero/u, 'PACK_BAD_MANIFEST'],
      ['a negative item stamp', (root) => itemOf(root, 0).set('iat', -1), /no earlier than the epoch/u, 'PACK_BAD_MANIFEST'],
      ['assembly before the span closed', (root) => root.set('at', SPAN_TO - 1), /assembly began at/u, 'PACK_BAD_MANIFEST'],
      ['a revision after the reads', (root) => dutyOf(root).set('rev', SPAN_TO + 1), /postdates the reads/u, 'PACK_BAD_MANIFEST'],
      ['an item at the excluded end of the span', (root) => itemOf(root, 2).set('iat', SPAN_TO), /outside the span/u, 'PACK_BAD_MANIFEST'],
      ['an item before the span', (root) => itemOf(root, 0).set('iat', SPAN_FROM - 1), /outside the span/u, 'PACK_BAD_MANIFEST'],
      ['a held figure younger than the oldest receipt', (root) => dutyOf(root).set('held', SPAN_TO - BASE - 1), /seconds held/u, 'PACK_BAD_MANIFEST'],
      ['no items at all', (root) => root.set('items', []), /non-empty items/u, 'PACK_BAD_MANIFEST'],
      ['items that is not an array', (root) => root.set('items', 'x'), /items must be an array/u, 'PACK_BAD_MANIFEST'],
      ['a missing span', (root) => root.delete('span'), /span must be a map/u, 'PACK_BAD_MANIFEST'],
      ['a missing chain', (root) => root.delete('chain'), /chain must be a map/u, 'PACK_BAD_MANIFEST'],
      ['a missing duty', (root) => root.delete('duty'), /duty must be a map/u, 'PACK_BAD_MANIFEST'],
      ['a digest of another width', (root) => chainOf(root).set('head', new Uint8Array(DIGEST_BYTES - 1)), /head must be a 32-byte bstr/u, 'PACK_BAD_MANIFEST'],
      ['an item predecessor of another width', (root) => itemOf(root, 0).set('prev', new Uint8Array(DIGEST_BYTES + 1)), /prev must be a 32-byte bstr/u, 'PACK_BAD_MANIFEST'],
      ['an empty id', (root) => itemOf(root, 0).set('id', ''), /must be between 1 and 65535 bytes/u, 'PACK_BAD_MANIFEST'],
      ['a receipt that is not bytes', (root) => itemOf(root, 0).set('receipt', 'x'), /receipt must be a bstr/u, 'PACK_BAD_MANIFEST'],
      ['a duty label that is not text', (root) => dutyOf(root).set('art', 19), /duty\.art must be a tstr/u, 'PACK_BAD_MANIFEST'],
      ['a provenance label outside the three, on an item', (root) => itemOf(root, 0).set('prov', 'synthetic'), /items\[0\]\.prov must be one of 'live', 'captured', 'fixture'/u, 'PACK_BAD_MANIFEST'],
      ['a provenance label outside the three, on the manifest', (root) => root.set('prov', 'synthetic'), /prov must be one of 'live', 'captured', 'fixture'/u, 'PACK_BAD_MANIFEST'],
      ['a version that is not an integer', (root) => root.set('v', '1'), /v must be an integer pack version/u, 'PACK_BAD_MANIFEST'],
      ['a version this package cannot read', (root) => root.set('v', 3), /version 3 is not a format this package reads/u, 'PACK_UNSUPPORTED_VERSION'],
    ];
    for (const [name, mutate, pattern, code] of cases) {
      const bytes = reSealed(good, mutate);
      const thrown = thrownBy(() => decodePack(bytes)) as ReceiptError;
      expect(thrown, `${name} was accepted`).toBeInstanceOf(ReceiptError);
      expect(thrown.message, name).toMatch(pattern);
      expect(thrown.code, `${name} answered another code`).toBe(code);
      expect(answered(() => verifyPack(bytes, { publicKey: KEY.publicKey })), `${name} answered differently once verified`).toBe(code);
    }
    // Two of these are the answers of the reader with no key in hand, which is the point of the split: a
    // document that contradicts itself does so whoever signed it.
    expect(codeOf(() => decodePack(reSealed(good, (root) => root.set('at', SPAN_TO - 1))))).toBe('PACK_BAD_MANIFEST');
    expect(codeOf(() => decodePack(reSealed(good, (root) => root.set('v', 3))))).toBe('PACK_UNSUPPORTED_VERSION');
  });

  it('holds the pack’s own provenance to the weakest of its items, in both directions', () => {
    // The member is a reduction and not a parameter: a value stronger than the weakest item would claim
    // more than the pack carries, and a value weaker than the weakest item would state a provenance
    // nothing in the pack has. Both are the document contradicting itself, and both are refused with the
    // two figures named so a writer reads what its items reduce to.
    const stronger = thrownBy(() => decodePack(signPack(manifestValue({ prov: 'live' })))) as ReceiptError;
    expect(stronger.code, 'a provenance stronger than the weakest item was read').toBe('PACK_BAD_MANIFEST');
    expect(stronger.message).toContain("prov is 'live' where the weakest of the items is 'fixture'");
    const run = chained(ENTRIES);
    const liveItems = run.items.map((one) => ({ ...one, prov: 'live' as const }));
    const weaker = thrownBy(() => decodePack(signPack(manifestValue({ prov: 'fixture', items: liveItems })))) as ReceiptError;
    expect(weaker.code, 'a provenance weaker than the weakest item was read').toBe('PACK_BAD_MANIFEST');
    expect(weaker.message).toContain("prov is 'fixture' where the weakest of the items is 'live'");
    // The control: the same run stating the value its items reduce to, which need not be fixture, is the
    // document a writer makes and a reader takes.
    const capturedItems = run.items.map((one) => ({ ...one, prov: 'captured' as const }));
    const accepted = verifyPack(signPack(manifestValue({ prov: 'captured', items: capturedItems })), { publicKey: KEY.publicKey });
    expect([accepted.manifest.prov, ...accepted.manifest.items.map((one) => one.prov)]).toEqual(['captured', 'captured', 'captured', 'captured']);
  });

  it('keeps the edges the format states rather than tightening them', () => {
    const good = signPack(manifestValue());
    const accepted: Array<[string, (root: Map<unknown, unknown>) => void]> = [
      ['assembly at the instant the span closes', (root) => root.set('at', SPAN_TO)],
      ['a revision at the instant the reads began', (root) => dutyOf(root).set('rev', SPAN_TO)],
      ['a held figure exactly the age of the oldest receipt', (root) => dutyOf(root).set('held', SPAN_TO - BASE)],
      ['an item at the included start of the span, and the held figure that implies', (root) => {
        itemOf(root, 0).set('iat', SPAN_FROM);
        dutyOf(root).set('held', SPAN_TO - SPAN_FROM);
      }],
      ['a period that is nothing', (root) => dutyOf(root).set('required', 0)],
      ['an id at the ceiling the framing states', (root) => itemOf(root, 0).set('id', 'a'.repeat(ID_RANGE.max))],
    ];
    for (const [name, mutate] of accepted) {
      // The structural edges are answered by the reader with no key, because none of them is a property of a
      // signature. The last two move bytes the chain hashes, so they are asked of `decodePack` alone.
      expect(answered(() => decodePack(reSealed(good, mutate))), `${name} was refused`).toBe('accepted');
    }
    // A label no entry of the registry carries is refused by name. The format still declares `art` a `tstr`,
    // so this is the registry's refusal rather than the layout's: the edge above keeps the format's own open
    // type, and the registry is the reader's question weighed against it.
    expect(
      answered(() => decodePack(reSealed(good, (root) => dutyOf(root).set('art', 'an-article-of-some-other-law')))),
    ).toBe('PACK_DUTY_UNKNOWN_LABEL');
  });

  it('keeps the duty readable and never judges it', () => {
    // A period the deployment states and a figure that falls short of it: the document is whole, the arithmetic
    // comes out the way it comes out, and nothing here answers whether the duty was met.
    const short = manifestValue({ duty: { art: '19(1)', rev: DUTY_LABEL_REGISTRY_REVISION, required: 31_536_000, held: 60 } });
    const met = manifestValue({ duty: { art: '19(1)', rev: DUTY_LABEL_REGISTRY_REVISION, required: 1, held: SPAN_TO - BASE } });
    const shortRead = verifyPack(signPack(short), { publicKey: KEY.publicKey });
    const metRead = verifyPack(signPack(met), { publicKey: KEY.publicKey });
    expect(shortRead.manifest.duty.held < shortRead.manifest.duty.required).toBe(true);
    expect(metRead.manifest.duty.held >= metRead.manifest.duty.required).toBe(true);
    // The same shape either way, which is how a caller is stopped from reporting the difference as the
    // reader's finding: the comparison that decides it belongs to whoever holds the mapping `rev` names.
    expect(Object.keys(shortRead.outcome).sort()).toEqual(Object.keys(metRead.outcome).sort());
    expect(answered(() => verifyPack(signPack(short), { publicKey: KEY.publicKey }))).toBe('accepted');
    // The reader weighs the duty-label registry this package publishes: the format still declares `art` a
    // `tstr`, so the registry is the reader's question rather than the layout's. The three labels the registry
    // carries are readable under the revision their entries demand, and a label no entry carries is refused by
    // name rather than read as a duty this package has never heard of.
    for (const art of ['19(1)', '19(2)', '26(6)']) {
      const bytes = signPack(manifestValue({ duty: { art, rev: DUTY_LABEL_REGISTRY_REVISION, required: 3_600, held: SPAN_TO - BASE } }));
      expect(answered(() => decodePack(bytes)), `a duty label of "${art}" was refused`).toBe('accepted');
      expect(decodePack(bytes).manifest.duty.art).toBe(art);
    }
    const unknown = signPack(manifestValue({ duty: { art: '12(1)', rev: DUTY_LABEL_REGISTRY_REVISION, required: 3_600, held: SPAN_TO - BASE } }));
    expect(answered(() => decodePack(unknown))).toBe('PACK_DUTY_UNKNOWN_LABEL');
  });

  it('checks every original as the receipt it claims to be', () => {
    const run = chained(ENTRIES);
    // The bytes are the signed receipt, whole and unaltered, and they parse and verify under the key the
    // manifest's own header designates, which is the one the pack was just verified under.
    expect(() => verifyPack(signPack(manifestValue()), { publicKey: KEY.publicKey })).not.toThrow();
    const junk = manifestValue({ items: [{ id: 'receipt-0', iat: BASE, prov: 'fixture', prev: run.items[0]!.prev, receipt: bytesOf('not a receipt at all') }, run.items[1]!, run.items[2]!] });
    const invalid = thrownBy(() => verifyPack(signPack(junk), { publicKey: KEY.publicKey })) as ReceiptError;
    expect(invalid.code).toBe('PACK_RECEIPT_INVALID');
    expect(invalid.message).toMatch(/receipt-0/u);
    // A receipt from another deployment, well signed by a key this pack does not name: the item's own bytes
    // verify against nothing the reader was handed, and the refusal says which item and with what answer.
    const foreign = manifestValue({ items: [run.items[0]!, { ...run.items[1]!, receipt: issueReceipt(receiptPayload(BASE + 1, 2), OTHER) }, run.items[2]!] });
    const foreignThrown = thrownBy(() => verifyPack(signPack(foreign), { publicKey: KEY.publicKey })) as ReceiptError;
    expect(foreignThrown.code).toBe('PACK_RECEIPT_INVALID');
    expect(foreignThrown.message).toMatch(/receipt-1 answers KID_MISMATCH/u);
    // One bit of one receipt: the chain would refuse that item too, and the originals are read first, so the
    // finding a caller hears is that this pack carries something other than the receipts it claims.
    const flipped = manifestValue({
      items: run.items.map((one, index) => (index === 1 ? { ...one, receipt: new Uint8Array(one.receipt.map((each) => each ^ 0x01)) } : one)),
    });
    expect(answered(() => verifyPack(signPack(flipped), { publicKey: KEY.publicKey }))).toBe('PACK_RECEIPT_INVALID');
    // A receipt naming a marking scheme this reader does not interpret is still a receipt, and this reader is
    // not where a marking policy is decided. The run is re-chained over those bytes, because a receipt is
    // inside the hash the next one names.
    const markedRun = chained(ENTRIES, new Uint8Array(DIGEST_BYTES), KEY, (iat, nonce) => ({
      ...receiptPayload(iat, nonce),
      mk: { sch: 'provenance-v1', d: sha256(bytesOf('one marked region')) },
    }));
    const markedPack = manifestValue({ chain: { anchor: markedRun.anchor, head: markedRun.head }, items: markedRun.items });
    expect(answered(() => verifyPack(signPack(markedPack), { publicKey: KEY.publicKey }))).toBe('accepted');
    expect(verifyPack(signPack(markedPack), { publicKey: KEY.publicKey }).outcome.walked[0]!.receipt.payload.mk.sch).toBe('provenance-v1');
    // Structural faults need no key, and an item whose original is junk is not a structural fault: a caller
    // with no key hears the manifest's own answers and nothing about the bytes inside the items.
    expect(answered(() => decodePack(signPack(junk)))).toBe('accepted');
  });

  it('binds an item to the stamp its own receipt attests, which is part of the walk', () => {
    // A receipt moved into a window it was never issued in, with the links repaired so the walk closes: the
    // store chains a receipt under the stamp it was handed, so the stamp and the receipt's own attestation are
    // two statements, and the equality of the two is the only thing that sees the move.
    const moved = { id: 'receipt-1', iat: BASE + 3_600, nonce: 2 };
    const run = chained([ENTRIES[0]!, moved, ENTRIES[2]!]);
    const end = BASE + 3_602;
    const restamped = manifestValue({
      at: end,
      span: { from: SPAN_FROM, to: end },
      chain: { anchor: run.anchor, head: run.head },
      duty: { art: '19(1)', rev: DUTY_LABEL_REGISTRY_REVISION, required: 3_600, held: end - BASE },
      items: run.items,
    });
    expect(answered(() => verifyPack(signPack(restamped), { publicKey: KEY.publicKey }))).toBe('accepted');
    // The same three receipts with the middle item's stamp written as a value its own receipt does not carry,
    // and its successor's link recomputed over the moved stamp so that the run still closes at the head.
    const liar: PackItem[] = [run.items[0]!, { ...run.items[1]!, iat: run.items[1]!.iat + 1 }, { ...run.items[2]!, prev: framedDigest({ ...run.items[1]!, iat: run.items[1]!.iat + 1 }) }];
    const broken = thrownBy(() => verifyPack(signPack({ ...restamped, items: liar }), { publicKey: KEY.publicKey })) as ReceiptError;
    expect(broken.code).toBe('PACK_RECEIPT_STAMP_MISMATCH');
    expect(broken.message).toMatch(/receipt-1 is chained under/u);
    // And the equality is not the walk: with the stamps honest again the same three receipts close cleanly,
    // so the refusal above arrived at the one relation that case moved.
    expect(answered(() => verifyPack(signPack(restamped), { publicKey: KEY.publicKey }))).toBe('accepted');
  });

  it('leaves the map that carries no claim alone, in both directions', () => {
    const payload = encodeCanonical(manifestMap(manifestValue()));
    const empty = seal(payload, KEY);
    const junk = new Map<unknown, unknown>([
      ['note', 'a signature a reader was never asked to trust'],
      [encodedNumber(3, 'f64'), encodedNumber(2.5, 'f64')],
      ['span', { from: 0, to: 1 }],
      [bytesOf('whatever'), 7],
    ]);
    const withJunk = seal(payload, KEY, packHeader(KEY.kid), junk, encodeKeepingTypes);
    // The format declares this the one map a signer fills at will, and enforcing an emptiness would buy
    // strictness with no security content behind it. Refusing these bytes would be a rule it does not state.
    expect(() => verifyPack(withJunk, { publicKey: KEY.publicKey })).not.toThrow();
    expect(decodePack(withJunk).envelope.unprotected.size).toBe(4);
    expect(decodePack(empty).envelope.unprotected.size).toBe(0);
    // And nothing is read out of it: these two documents differ in nothing but the map outside the signature,
    // so every finding the reader reports is identical, including the window it answers for.
    const a = verifyPack(empty, { publicKey: KEY.publicKey });
    const b = verifyPack(withJunk, { publicKey: KEY.publicKey });
    expect(b.manifest).toEqual(a.manifest);
    expect(b.outcome).toEqual(a.outcome);
    expect(b.header).toEqual(a.header);
    // The junk survives the read as the bytes it was, which is the whole of what a reader may do with it.
    expect(b.envelope.unprotected.get('note')).toBe('a signature a reader was never asked to trust');
  });

  it('frames a chained record the way the specification states it and no other way', () => {
    const first = chained(ENTRIES).items[0]!;
    const honest = packRecordDigest(first);
    expect(toHex(honest)).toBe(toHex(sha256(framingInput(first))));
    expect(honest.length).toBe(DIGEST_BYTES);
    const input = framingInput(first);
    expect(input[0]).toBe(0);
    expect(input.length).toBe(1 + DIGEST_BYTES + 8 + 2 + bytesOf(first.id).length + first.receipt.length);
    for (const [name, moved] of [
      ['the predecessor', packRecordDigest({ ...first, prev: sha256(bytesOf('elsewhere')) })],
      ['the stamp', packRecordDigest({ ...first, iat: first.iat + 1 })],
      ['the name', packRecordDigest({ ...first, id: `${first.id}x` })],
      ['the bytes', packRecordDigest({ ...first, receipt: bytesOf('a different receipt') })],
    ] as Array<[string, Uint8Array]>) {
      expect(toHex(moved), `moving ${name} left the record digest alone`).not.toBe(toHex(honest));
    }
    // Big-endian and unsigned, which the stamp's eight bytes show: one past 2^32 moves the fourth byte from the
    // left and nothing after it.
    expect([...framingInput({ id: 'a', iat: 2 ** 32, prev: new Uint8Array(32), receipt: new Uint8Array(0) }).subarray(33, 41)]).toEqual([0, 0, 0, 1, 0, 0, 0, 0]);
    expect(() => packRecordDigest({ id: 'a', iat: 1, prev: new Uint8Array(31), receipt: new Uint8Array(0) })).toThrow(/predecessor of 31 bytes/u);
    expect(() => packRecordDigest({ id: '', iat: 1, prev: new Uint8Array(32), receipt: new Uint8Array(0) })).toThrow(/an id of 0 bytes/u);
  });

  it('reproduces the digest of every record image this repository published', () => {
    // Where a sentence of the CDDL and these images disagree about a frame, the images are the authority, and
    // this is the case that settles it for the reader's own digest function: the published predecessor, stamp,
    // id and payload bytes go in, and the `digestHex` the store wrote comes out.
    const vectors = JSON.parse(readFileSync(vectorsPath, 'utf8')) as {
      layout: { record: string; kinds: { receipt: number; trim: number }; digestInput: string };
      scenarios: Array<{ name: string; records: Array<Record<string, unknown>> }>;
    };
    expect(vectors.layout.record).toBe('len:u32 || kind:u8 || prev:32 || iat:u64 || idLen:u16 || id || payload || digest:32');
    let checked = 0;
    for (const scenario of vectors.scenarios) {
      for (const record of scenario.records) {
        // A trim carries no receipt, so it is never a pack item and its empty id belongs to no frame this
        // reader rebuilds. The count below is what keeps that skip from becoming a silent one.
        if (Number(record.kind) !== vectors.layout.kinds.receipt) continue;
        const item: FrameInput = {
          id: String(record.id),
          iat: Number(record.iat),
          prev: fromHex(String(record.prevHex)),
          receipt: fromBase64Url(String(record.payloadBase64Url), 'PACK_MALFORMED_CBOR'),
        };
        expect(toHex(packRecordDigest(item)), `${scenario.name} record at offset ${String(record.offset)}`).toBe(String(record.digestHex));
        const frame = framingInput(item);
        const view = new DataView(frame.buffer, frame.byteOffset);
        expect([view.getUint16(41), bytesOf(item.id).length], `${scenario.name} states an id length the frame does not carry`).toEqual([bytesOf(item.id).length, bytesOf(item.id).length]);
        checked += 1;
      }
    }
    expect(checked, 'the published images carry no receipt record to check the framing against').toBeGreaterThan(0);
  });

  it('refuses a signature over bytes the issuer did not choose', () => {
    const bytes = signPack(manifestValue());
    const flipped = new Uint8Array(bytes);
    const at = flipped.length - 70;
    flipped[at] = (flipped[at] ?? 0) ^ 0x01;
    // The signature is checked before the manifest is read, so a mutated byte is a refusal about the bytes and
    // never a structural answer the document did not earn.
    expect(codeOf(() => verifyPack(flipped, { publicKey: KEY.publicKey }))).toBe('INVALID_SIGNATURE');
    expect(codeOf(() => verifyPack(bytes, { publicKey: OTHER.publicKey }))).toBe('PACK_KID_MISMATCH');
    // The framing the signature covers is the whole contract of a COSE document, and it is the receipt's own
    // framing around this container's payload: a reimplementer comparing two readers starts from these bytes.
    const [prot, , payload] = elementsOf(bytes);
    expect(toHex(packSigStructure(prot as Uint8Array, payload as Uint8Array))).toBe(toHex(encodeCanonical(['Signature1', prot, new Uint8Array(0), payload])));
    expect(toHex(packSigStructure(prot as Uint8Array, payload as Uint8Array, bytesOf('aad')))).not.toBe(toHex(packSigStructure(prot as Uint8Array, payload as Uint8Array)));
  });

  it('refuses an item the reader cannot identify, which is a name and not a link', () => {
    const run = chained(ENTRIES);
    const collided = manifestValue({ items: [...run.items, { ...run.items[1]!, id: run.items[0]!.id }] });
    // Chained honestly is impossible here by construction, and that is the point: the name sits inside the
    // hash, so both spellings of it hash perfectly and nothing about a chain says two items share a name. The
    // links order a pack and the name identifies it, and a refusal that reports an item by name would otherwise
    // mean whichever of the two a reader met first.
    expect(codeOf(() => decodePack(signPack(collided)))).toBe('PACK_DUPLICATE_ID');
    expect(codeOf(() => verifyPack(signPack(collided), { publicKey: KEY.publicKey }))).toBe('PACK_DUPLICATE_ID');
  });

  it('refers to what its sealed slots name, and refuses each way the two can disagree', () => {
    const tcbHeader = bytesOf('the issuer chain that arrived beside the tcb info');
    const tcb = material('tcb-info', 24, tcbHeader);
    const rim = material('rim-bytes');
    const run = chained(ENTRIES, new Uint8Array(DIGEST_BYTES), KEY, (iat, nonce) => anchored(iat, nonce, { col: tcb.sha256, val: rim.sha256 }));
    // The references one run owes: every held slot of every sealed receipt, answered in the order the items are.
    const referencesFor = (items: readonly PackItem[]): PackCustodyEntry[] =>
      items.flatMap((one) => [
        reference(one.id, 'col', tcb.bytes, one.iat, { c: tcb.chainSha256, a: 'served' }),
        reference(one.id, 'val', rim.bytes, one.iat),
      ]);
    const references = referencesFor(run.items);
    const over = (custody: readonly PackCustodyEntry[], attached: readonly PackAttachedObject[]): PackManifest =>
      manifestValue({ chain: { anchor: run.anchor, head: run.head }, items: run.items, custody, attached });
    const honest = over(references, [tcb, rim]);

    // The acceptance, both directions and through the writer: a slot answered by a reference inside the pack is not
    // a question a reader has to leave the container for, the two objects a run names are attached once however many
    // sealed receipts name them, and the reference that states a header arrived beside one of them is what makes the
    // pair weighable by a reader that holds both halves.
    expect(answered(() => issuerSignsPack(honest, KEY)), 'the writer signed what it should not have').toBe('accepted');
    expect(answered(() => decodePack(signPack(honest)))).toBe('accepted');
    expect(() => verifyPack(signPack(honest), { publicKey: KEY.publicKey })).not.toThrow();
    const read = decodePack(signPack(honest)).manifest;
    expect(read.custody.map((one) => [one.k.item, one.k.slot])).toEqual([
      ['receipt-0', 'col'],
      ['receipt-0', 'val'],
      ['receipt-1', 'col'],
      ['receipt-1', 'val'],
      ['receipt-2', 'col'],
      ['receipt-2', 'val'],
    ]);
    expect(custodyForSlot(read, 'receipt-1', 'col').b).toEqual(tcb.sha256);
    expect(custodyForSlot(read, 'receipt-1', 'col').a).toBe('served');

    // A run whose slots all state an absence owes the pack nothing, and an empty reference list is that statement
    // rather than a shortage: this is the acceptance that keeps the resolution rule from reading an absent slot as a
    // missing entry, and it is the shape every published pack in this repository is sealed in.
    const nowhere = chained(ENTRIES, new Uint8Array(DIGEST_BYTES), KEY, (iat, nonce) => anchored(iat, nonce, {}));
    const emptySealed = signPack(manifestValue({ chain: { anchor: nowhere.anchor, head: nowhere.head }, items: nowhere.items }));
    expect(answered(() => decodePack(emptySealed)), 'a pack referring to nothing for slots that state nothing was refused').toBe('accepted');

    const faults: Array<[string, readonly PackCustodyEntry[], readonly PackAttachedObject[], string, RegExp]> = [
      [
        'a held slot no reference answers for',
        references.slice(1),
        [tcb, rim],
        'PACK_CUSTODY_UNRESOLVED',
        /receipt-0 states a held col digest [0-9a-f]{64} no custody entry of this pack answers for/u,
      ],
      [
        'a reference naming no held slot',
        [...references.slice(1), reference('receipt-9', 'col', tcb.bytes, BASE)],
        [tcb, rim],
        'PACK_CUSTODY_UNNAMED',
        /custody\[5\] answers for receipt-9 at col stating [0-9a-f]{64}, which is no held slot of any receipt this pack seals/u,
      ],
      [
        'a reference stating a digest its slot does not state',
        references.map((one, index) => (index === 0 ? { ...one, b: sha256(bytesOf('a different document')) } : one)),
        [tcb, rim],
        'PACK_CUSTODY_UNNAMED',
        /custody\[0\] answers for receipt-0 at col stating [0-9a-f]{64}, which is no held slot of any receipt this pack seals/u,
      ],
      [
        'an instant spelled in milliseconds',
        references.map((one, index) => (index === 0 ? { ...one, s: BASE * 1_000 } : one)),
        [tcb, rim],
        'PACK_CUSTODY_UNIT_OUTSIDE_BAND',
        new RegExp(`custody\\[0\\]\\.s states ${String(BASE * 1_000)}, which is not a whole number of Unix seconds between 1000000000 and 4294967295`, 'u'),
      ],
      [
        'a window whose end lies past the band',
        references.map((one, index) => (index === 1 ? { ...one, w: { from: one.w.from, to: 5_000_000_000 } } : one)),
        [tcb, rim],
        'PACK_CUSTODY_UNIT_OUTSIDE_BAND',
        /custody\[1\]\.w\.to states 5000000000, which is not a whole number of Unix seconds/u,
      ],
      [
        'a reference whose window states no end the format can read',
        references.map((one, index) => (index === 2 ? { ...one, w: { from: 999_999_999, to: one.w.to } } : one)),
        [tcb, rim],
        'PACK_CUSTODY_UNIT_OUTSIDE_BAND',
        /custody\[2\]\.w\.from states 999999999, which is not a whole number of Unix seconds/u,
      ],
      [
        'more references than the sealed receipts can name',
        [...references, reference('receipt-3', 'col', tcb.bytes, BASE)],
        [tcb, rim],
        'PACK_BAD_MANIFEST',
        /custody holds 7 references, past the 6 slots 3 sealed receipts can name/u,
      ],
      [
        'an attached object that misstates its own bytes',
        references,
        [tcb, { bytes: rim.bytes, sha256: tcb.sha256, chain: null, chainSha256: null }],
        'PACK_ATTACHED_DIGEST_MISMATCH',
        /attached\[1\] states [0-9a-f]{64} and its bytes hash to [0-9a-f]{64}/u,
      ],
      [
        'one digest attached twice',
        references,
        [tcb, { bytes: tcb.bytes, sha256: tcb.sha256, chain: tcb.chain, chainSha256: tcb.chainSha256 }],
        'PACK_ATTACHED_DUPLICATE',
        /attached\[1\] repeats the digest [0-9a-f]{64} already attached at attached\[0\]/u,
      ],
      [
        'an attached object no reference names',
        references,
        [tcb, rim, material('a document no reference names')],
        'PACK_ATTACHED_UNNAMED',
        /attached\[2\] holds [0-9a-f]{64}, which is the body digest of no reference this pack signs for/u,
      ],
      [
        'a header that does not hash to the digest stated beside it',
        references,
        [{ ...tcb, chain: bytesOf('a chain nothing signed for') }, rim],
        'PACK_ATTACHED_DIGEST_MISMATCH',
        /attached\[0\] states [0-9a-f]{64} for its header and that header hashes to [0-9a-f]{64}/u,
      ],
      [
        'a header carried with no digest stated for it',
        references,
        [{ ...tcb, chainSha256: null }, rim],
        'PACK_BAD_MANIFEST',
        /attached\[0\] carries a header and states no digest for it, where the format pairs the two/u,
      ],
      [
        'a header carried beside a reference that states none',
        references,
        [tcb, { ...rim, chain: bytesOf('a header no reference states a digest for'), chainSha256: sha256(bytesOf('a header no reference states a digest for')) }],
        'PACK_ATTACHED_DIGEST_MISMATCH',
        /attached\[1\] carries a header digesting to [0-9a-f]{64} beside the reference for receipt-0 at val, which states nothing/u,
      ],
      [
        'a request past the length the layout states for it',
        references.map((one, index) => (index === 0 ? { ...one, u: 'x'.repeat(REQUEST_RANGE.max + 1) } : one)),
        [tcb, rim],
        'PACK_BAD_MANIFEST',
        new RegExp(
          `custody\\[0\\]\\.u must be between ${String(REQUEST_RANGE.min)} and ${String(REQUEST_RANGE.max)} bytes, got ${String(REQUEST_RANGE.max + 1)}`,
          'u',
        ),
      ],
      [
        'an object past the byte ceiling the format states',
        references,
        [tcb, material('oversized', ID_RANGE.max + 1)],
        'PACK_BAD_MANIFEST',
        /attached\[1\] holds 65536 bytes, past the 65535 a pack already bounds/u,
      ],
      [
        'more objects than the sealed receipts can name',
        references,
        [tcb, rim, material('third'), material('fourth'), material('fifth'), material('sixth'), material('seventh')],
        'PACK_BAD_MANIFEST',
        /attached holds 7 objects, past the 6 slots 3 sealed receipts can name/u,
      ],
    ];
    for (const [name, custody, attached, code, pattern] of faults) {
      // The writer refuses to sign what its own reader refuses, and the same document made past the writer is
      // answered by both readings of the reader, keyless and verified, with the code and the position named.
      const manifest = over(custody, attached);
      const written = thrownBy(() => issuerSignsPack(manifest, KEY)) as ReceiptError;
      expect(written, `${name} was signed`).toBeInstanceOf(ReceiptError);
      expect(written.code, `${name} was refused by the writer under another code`).toBe(code);
      const bytes = signPack(manifest);
      const readThrown = thrownBy(() => decodePack(bytes)) as ReceiptError;
      expect(readThrown.code, `${name} answered another code structurally`).toBe(code);
      expect(readThrown.message, `${name} named no position`).toMatch(pattern);
      expect(answered(() => verifyPack(bytes, { publicKey: KEY.publicKey })), `${name} answered differently once verified`).toBe(code);
    }

    // Neither ceiling is tightened past what the format states: an object of exactly the byte ceiling, and a list of
    // exactly the slots the run names, are both lawful and both resolve.
    const edge = material('at the byte ceiling', ID_RANGE.max);
    const cols = [material('col-1'), material('col-2'), material('col-3')];
    const vals = [material('val-1'), material('val-2'), material('val-3')];
    const full = chained(ENTRIES, new Uint8Array(DIGEST_BYTES), KEY, (iat, nonce) =>
      anchored(iat, nonce, { col: cols[nonce - 1]?.sha256, val: vals[nonce - 1]?.sha256 }),
    );
    const fullReferences = full.items.flatMap((one, index) => [
      reference(one.id, 'col', (cols[index] as PackAttachedObject).bytes, one.iat),
      reference(one.id, 'val', (vals[index] as PackAttachedObject).bytes, one.iat),
    ]);
    const atBothCeilings = (attached: readonly PackAttachedObject[]): Uint8Array =>
      signPack(manifestValue({ chain: { anchor: full.anchor, head: full.head }, items: full.items, custody: fullReferences, attached }));
    expect(answered(() => decodePack(atBothCeilings([...cols, ...vals]))), 'a list exactly as long as the slots was refused').toBe('accepted');
    const single = chained([ENTRIES[0]!], new Uint8Array(DIGEST_BYTES), KEY, (iat, nonce) => anchored(iat, nonce, { col: edge.sha256 }));
    const atByteCeiling = signPack(
      manifestValue({
        chain: { anchor: single.anchor, head: single.head },
        items: single.items,
        custody: [reference(single.items[0]!.id, 'col', edge.bytes, single.items[0]!.iat)],
        attached: [edge],
      }),
    );
    expect(answered(() => decodePack(atByteCeiling)), 'an object at the byte ceiling was refused').toBe('accepted');
    // The request's own ceiling is read the same way: the layout states the figure once, in `PackCustody.u`, and a
    // reference at exactly that length is lawful rather than a shape this reader tightens on its own account.
    const atRequestCeiling = over(
      references.map((one, index) => (index === 0 ? { ...one, u: 'x'.repeat(REQUEST_RANGE.max) } : one)),
      [tcb, rim],
    );
    expect(answered(() => decodePack(signPack(atRequestCeiling))), 'a request at the ceiling the layout states was refused').toBe('accepted');
    expect(answered(() => issuerSignsPack(atRequestCeiling, KEY)), 'the writer refused a pack its own reader accepts').toBe('accepted');
  });

  it('refuses the member this version retired, and names which half it met', () => {
    const honest = signPack(manifestValue({ custody: [], attached: [] }));

    // Two faults, one retired member. A manifest that names `carried` and nothing else is what every pack published
    // before the reference list carries, and the closed map refuses it by that name: the member this version replaced
    // is not read with it dropped, which is the reading that would verify old bytes against new semantics while the
    // version number said nothing about either. The refusal reaches the same document whether or not `custody` rides
    // beside it, because a member the format does not define is a defect whoever else the document gets right.
    const oldBytes = reSealed(honest, (root) => {
      root.delete('custody');
      root.delete('attached');
      root.set('carried', [
        new Map<string, unknown>([
          ['bytes', bytesOf('the body an earlier v1 held')],
          ['sha256', sha256(bytesOf('the body an earlier v1 held'))],
        ]),
      ]);
    });
    const retired = thrownBy(() => verifyPack(oldBytes, { publicKey: KEY.publicKey })) as ReceiptError;
    expect(retired.code).toBe('PACK_BAD_MANIFEST');
    expect(retired.message).toMatch(/manifest carries a member the format does not define: 'carried'/u);
    const bothNamed = reSealed(honest, (root) => root.set('carried', []));
    expect((thrownBy(() => decodePack(bothNamed)) as ReceiptError).message).toMatch(
      /manifest carries a member the format does not define: 'carried'/u,
    );

    // The other half: a manifest that simply leaves the reference list out is refused as the member it is missing,
    // and the message names `custody`. Without this second assertion the pair of rules that keep an old pack from
    // reading as a new one would be pinned by one of them alone, and a reader that softened the closed-map rule
    // would then verify old bytes against new semantics with nothing in the version number to say so.
    const missing = reSealed(honest, (root) => root.delete('custody'));
    const absent = thrownBy(() => decodePack(missing)) as ReceiptError;
    expect(absent.code).toBe('PACK_BAD_MANIFEST');
    expect(absent.message).toContain('custody must be an array');
    // And the writer is asked the same question before any bytes exist, which is where a deployment holding an
    // object of the retired shape learns the member it owes rather than shipping a pack that names nothing.
    const shapeRetired = { ...manifestValue(), custody: undefined, carried: [] } as unknown as PackManifest;
    expect((thrownBy(() => encodePackManifest(shapeRetired)) as ReceiptError).message).toContain('custody must be an array');
    expect((thrownBy(() => issuerSignsPack(shapeRetired, KEY)) as ReceiptError).code).toBe('PACK_BAD_MANIFEST');
  });

  it('resolves a held slot digest to the material it names, and hands the reference beside it', () => {
    const tcbHeader = bytesOf('the issuer chain that arrived beside the tcb info');
    const tcb = material('tcb-info', 24, tcbHeader);
    const rim = material('rim-bytes');
    const run = chained(ENTRIES, new Uint8Array(DIGEST_BYTES), KEY, (iat, nonce) => anchored(iat, nonce, { col: tcb.sha256, val: rim.sha256 }));
    const references = run.items.flatMap((one) => [
      reference(one.id, 'col', tcb.bytes, one.iat, { c: tcb.chainSha256, a: 'served' }),
      reference(one.id, 'val', rim.bytes, one.iat),
    ]);
    const over = (custody: readonly PackCustodyEntry[], attached: readonly PackAttachedObject[]): PackManifest =>
      manifestValue({ chain: { anchor: run.anchor, head: run.head }, items: run.items, custody, attached });
    const honest = over(references, [tcb, rim]);

    // One digest per half of the anchor, asked of a manifest read out of a signed pack, out of a verified one, and
    // out of an object assembled in memory that no reader has ever run the format's check over. The three answer
    // alike because the lookup keys on the digest alone, and the bytes come back as the entry's own and not as a
    // copy: whoever weighs attached material weighs what the pack held, and a re-encoding of it would put a third
    // set of bytes in the story. The record named is the first in item order, since all three receipts name these
    // two digests and the pack attaches each of them once. The reference rides along beside the material because
    // the pair is one statement: the entry says where the bytes came from and when, and the material is nothing to
    // a reader that cannot say which observation it answers for.
    for (const one of [decodePack(signPack(honest)).manifest, verifyPack(signPack(honest), { publicKey: KEY.publicKey }).manifest, honest]) {
      const col = resolveAttached(one, tcb.sha256);
      expect([col.item, col.slot, col.iat]).toEqual(['receipt-0', 'col', BASE]);
      expect(col.bytes).toBe(required(one.attached[0], 'the honest pack states no first object').bytes);
      expect(col.chain).toEqual(tcbHeader);
      expect(col.chainSha256).toEqual(tcb.chainSha256);
      expect(col.custody.k).toEqual({ item: 'receipt-0', slot: 'col' });
      expect(col.custody.a).toBe('served');
      const val = resolveAttached(one, rim.sha256);
      expect([val.item, val.slot, val.iat]).toEqual(['receipt-0', 'val', BASE]);
      expect(toHex(sha256(val.bytes))).toBe(toHex(rim.sha256));
      // The answer states no second copy of the digest it was keyed by, so the slot stays its one owner.
      expect(Object.keys(val).sort()).toEqual(['bytes', 'chain', 'chainSha256', 'custody', 'iat', 'item', 'slot']);
      expect(val.chain).toBeNull();
      expect(val.chainSha256).toBeNull();
    }

    // A pack that attaches nothing is whole: the references answer for every slot and the arm is the material a
    // deployment holds rights to hand on. The lookup's answer is the refusal it has always carried, and the detail
    // says which of the two absences the caller met, because reaching past what the container undertook is the
    // caller's action and not a defect of the document.
    const unattached = over(references, []);
    expect(answered(() => decodePack(signPack(unattached)))).toBe('accepted');
    const short = thrownBy(() => resolveAttached(unattached, rim.sha256)) as ReceiptError;
    expect(short.code).toBe('PACK_ATTACHED_UNRESOLVED');
    expect(short.message).toContain(`receipt-0 states a held val digest ${toHex(rim.sha256)} this pack attaches no object for`);
    // The lookup answers the one digest it was handed and adjudicates nothing about the rest of the list, so the
    // object this pack does attach still resolves beside the one it does not.
    const half = over(references, [tcb]);
    expect(resolveAttached(half, tcb.sha256).item).toBe('receipt-0');

    // An entry whose bytes do not hash to the digest it states, reached through that digest. The recompute is the
    // lookup's own rather than borrowed from a check the caller may never have run, which is what makes the answer
    // safe for a manifest built in memory: a stated digest buys nothing unless the bytes behind it agree.
    const lying = over(references, [{ bytes: rim.bytes, sha256: tcb.sha256, chain: null, chainSha256: null }]);
    const mismatched = thrownBy(() => resolveAttached(lying, tcb.sha256)) as ReceiptError;
    expect(mismatched.code).toBe('PACK_ATTACHED_DIGEST_MISMATCH');
    expect(mismatched.message).toContain(`attached[0] states ${toHex(tcb.sha256)} and its bytes hash to ${toHex(rim.sha256)}`);
    expect(answered(() => decodePack(signPack(lying)))).toBe('PACK_ATTACHED_DIGEST_MISMATCH');
    // Asked by the digest those same bytes really hash to, the same document answers a different member of the same
    // set, because the lookup travels from the key to the entry and finds nothing there: the list's own check names
    // the mislabeled entry, and the question names the slot it cannot answer. Both refuse, in the codes the format
    // already publishes, which is what the two readings have in common.
    const askedTrueSide = thrownBy(() => resolveAttached(lying, rim.sha256)) as ReceiptError;
    expect(askedTrueSide.code).toBe('PACK_ATTACHED_UNRESOLVED');
    expect(askedTrueSide.message).toContain(`receipt-0 states a held val digest ${toHex(rim.sha256)} this pack attaches no object for`);

    // A header that does not hash to what the reference beside it states, asked of a manifest no reader has run the
    // format's check over. The list-wide refusal is the same code and the same pair of figures, and the lookup owes
    // the same answer to an in-memory object it was handed rather than decoded.
    const movedHeader = over(references, [{ ...tcb, chain: bytesOf('a chain lifted from elsewhere') }, rim]);
    expect(answered(() => decodePack(signPack(movedHeader)))).toBe('PACK_ATTACHED_DIGEST_MISMATCH');
    expect((thrownBy(() => resolveAttached(movedHeader, tcb.sha256)) as ReceiptError).code).toBe('PACK_ATTACHED_DIGEST_MISMATCH');

    // Bytes the pack attaches that no sealed slot names, asked by their own digest: the other direction of the same
    // disagreement, holding its own code because the construction to fix is the other one.
    const extra = material('a document no slot names');
    const overfull = over(references, [tcb, rim, extra]);
    expect(answered(() => resolveAttached(overfull, extra.sha256))).toBe('PACK_ATTACHED_UNNAMED');
    expect(answered(() => decodePack(signPack(overfull)))).toBe('PACK_ATTACHED_UNNAMED');

    // A digest nothing in the pack states and no slot names is a question this container never agreed to answer, and
    // the detail says so on both halves rather than blaming a receipt that named nothing.
    const unheard = sha256(bytesOf('material this pack never saw'));
    const outside = thrownBy(() => resolveAttached(honest, unheard)) as ReceiptError;
    expect(outside.code).toBe('PACK_ATTACHED_UNRESOLVED');
    expect(outside.message).toContain(`no attached object of this pack states ${toHex(unheard)} and no held slot of any receipt it seals names it`);

    // An anchor whose every slot states an absence names no digest, so nothing resolves out of it and no absence is
    // ever read as a missing object.
    const nowhere = chained(ENTRIES, new Uint8Array(DIGEST_BYTES), KEY, (iat, nonce) => anchored(iat, nonce, {}));
    const silent = manifestValue({ chain: { anchor: nowhere.anchor, head: nowhere.head }, items: nowhere.items });
    expect(answered(() => resolveAttached(silent, tcb.sha256))).toBe('PACK_ATTACHED_UNRESOLVED');

    // The width of the key is the format's own, asked before a byte is hashed or a receipt decoded, and answered as
    // the call rather than as a hole in the pack: a digest no reader can name is a question with no answer.
    expect(answered(() => resolveAttached(honest, new Uint8Array(DIGEST_BYTES - 1)))).toBe('PACK_BAD_MANIFEST');
    expect(answered(() => resolveAttached(honest, new Uint8Array(DIGEST_BYTES + 1)))).toBe('PACK_BAD_MANIFEST');

    // The reference a slot answers for is read on its own, and a slot the pack refers to nowhere is refused with the
    // code the format's own check uses for the same absence, so a caller asking one question at a time hears the
    // same refusal it would hear from a reader walking the whole manifest.
    expect(custodyForSlot(honest, 'receipt-2', 'val').b).toEqual(rim.sha256);
    expect(answered(() => custodyForSlot(honest, 'receipt-9', 'col'))).toBe('PACK_CUSTODY_UNRESOLVED');
    expect(answered(() => custodyForSlot(silent, 'receipt-0', 'col'))).toBe('PACK_CUSTODY_UNRESOLVED');
  });

  it('is named by the section of the specification it implements, and says no more than it does', () => {
    // Section 5.2 states the framing and the walk, and this is the case that ties its prose about this
    // repository to the code that prose names: the file it names is there, and the claims it makes about what
    // the reader answers are claims a refusal or an absence in the source can be asked about.
    const spec = readFileSync(specPath, 'utf8');
    const readerSource = readFileSync(readerSourcePath, 'utf8');
    const start = spec.indexOf('### 5.2 Record framing and chain recomputation');
    const end = spec.indexOf('### 5.3', start);
    expect(start, 'section 5.2 is not in the specification').toBeGreaterThanOrEqual(0);
    const body = spec.slice(start, end < 0 ? spec.length : end).replace(/\s+/gu, ' ');
    const paragraph = 'What this repository reads of a pack.';
    expect(body.split(paragraph).length - 1, 'the section names this reader, once').toBe(1);
    expect(existsSync(readerSourcePath), 'the section names a file that is not there').toBe(true);
    for (const named of ['packages/receipt/src/pack.ts', 'packages/receipt/pack.cddl', PACK_CONTENT_TYPE]) {
      expect(body, `the section does not name ${named}`).toContain(named);
    }
    // The resolution rule, held to the code it describes rather than to this file's memory of it. The section
    // says each item verifies under the key its own header names, that a resolver is asked once per kid, and
    // that a pinned key still answers the whole container; the reader that does those three is read back here,
    // so either side moving alone makes the prose and the code disagree, which is the failure this case exists
    // to catch.
    expect(body, 'the section does not say which key an item verifies under').toContain(
      "verifies each item's receipt as a receipt, under the key that item's own header names",
    );
    expect(body, 'the section does not say what a resolver is asked for').toContain(
      'a resolver is asked once for each kid the documents name',
    );
    expect(readerSource, 'the reader does not forward one designation to each item').toMatch(/verifyReceipt\(item\.receipt, options\)/u);
    expect(readerSource, 'the reader resolves the envelope key after checking its signature').toMatch(
      /const publicKey = envelopeKey\(envelope\.header\.kid, options\);[\s\S]*?!ed25519\.verify/u,
    );
    // What the section must still refuse to claim. A key handed to this reader is not authenticated by it, the
    // keys a rotation-spanning pack needs are the ones section 5's step 2 already names for a receipt, and no
    // sentence may describe one key answering every document.
    expect(body, 'the section overstates what resolution buys').toContain('It authenticates no key.');
    expect(body, 'the section does not say what a caller has to supply').toContain(
      'pinned in the policy AND declared by the deployment manifest',
    );
    expect(body, 'the section still describes one key answering every document').not.toMatch(/under the key the manifest's own header designates/u);
    // The two findings the paragraph says are kept apart, and the window comparison it leaves to the reader: a
    // run can close cleanly over fewer receipts than the window it states, and only the pair of the two fields
    // says so. A caller printing the count alone would be reporting a window it was never shown complete.
    const honest = manifestValue();
    const shorter = chained([ENTRIES[0]!, ENTRIES[2]!]);
    const shortened = manifestValue({ chain: { anchor: shorter.anchor, head: shorter.head }, items: shorter.items });
    const walked = verifyPack(signPack(shortened), { publicKey: KEY.publicKey });
    expect(walked.outcome.walked.map((one) => one.item.id)).toEqual(['receipt-0', 'receipt-2']);
    expect(walked.outcome.span).toEqual(honest.span);
    expect(walked.outcome.walked.length).not.toBe(honest.items.length);
    // The writer is public and both halves leave the package. A name dropped from the entry point would leave a
    // caller with a reader and no way to make the bytes, which is the asymmetry the writer closes, and the
    // bytes it writes are held against this file's own framing in `pack-encoder.test.ts`.
    const surface = readFileSync(fileURLToPath(new URL('../src/index.ts', import.meta.url)), 'utf8');
    expect(surface).toMatch(/from '\.\/pack\.js'/u);
    for (const name of [
      'encodePackManifest',
      'encodePackProtectedHeader',
      'sealPack',
      'signPack',
      'decodePack',
      'verifyPack',
      'packRecordDigest',
      'packSigStructure',
    ]) {
      expect(readerSource, `pack.ts does not export ${name}`).toMatch(new RegExp(`^export function ${name}\\(`, 'mu'));
      expect(surface, `the package entry does not hand out ${name}`).toContain(`\n  ${name},`);
    }
    expect(
      spec,
      'the specification still claims this repository reads no pack, which the paragraph above refutes',
    ).not.toMatch(/nothing (?:here|in this repository) reads a pack/iu);
    expect(
      spec,
      'the specification still claims nothing in this repository writes a pack, which the writer refutes',
    ).not.toMatch(/nothing in this repository assembles a pack/iu);
    // Two more sentences the published vectors refute rather than this file's own code: one accepted pack this
    // repository publishes attaches a served body beside the header that arrived with it, so the arm is filled by something this
    // repository generates even though no path a deployment runs ever fills it. The posture stays narrower than
    // "nothing attaches a byte" and has to stay that way, or the document would be refuting its own suite.
    expect(
      spec,
      'the specification still claims no pack this repository publishes attaches material, which the published served pair refutes',
    ).not.toMatch(/no pack (?:published by this repository|of this repository|assembled here|here)[^.]*attaches/iu);
    expect(
      spec,
      'the specification still claims nothing of this repository fills the byte arm, which its own generator refutes',
    ).not.toMatch(/nothing (?:in this repository|here) (?:fills|writes)[^.]*arm/iu);
    expect(
      readerSource,
      'the verified pack does not carry the ordering finding beside the run and the window',
    ).toMatch(/outcome: \{ walked, span: manifest\.span, ordering: stampOrderFindings\(walked\) \}/u);
  });
});

/**
 * The key designation `verifyPack` offers, which is the seam `verifyReceipt` has always offered and the reason a
 * pack whose span crosses a rotation is readable at all: a deployment rotates its signing key, the manifest's
 * `keys[]` retains the superseded epoch, and a caller that already adjudicates epochs for one receipt can hand
 * this reader the same set.
 *
 * Every case runs through the reader's public entry point, and the two-epoch pack is assembled here out of the
 * package's own receipt writer and this file's own framing rather than mocked, because what is under test is
 * which key each document was checked against. A resolver records the kids it was asked for, and the resolver
 * that reports its own consultation is how the orderings are proved: an answer that arrived after a key had
 * been reached would fail as that exception rather than as a code.
 */
describe('the pack verifier resolves keys the way the receipt verifier does', () => {
  const good = signPack(manifestValue());
  const both = (): PackVerifyOptions => ({ resolveKey: keySet([KEY, OTHER]).resolveKey });

  it('refuses a verification it was given no key for, and says that it was the call', () => {
    // The fault is in the call, so it is answered before a byte is read: a caller that handed over neither is
    // not being told anything about the document it was holding, and answering a document question instead
    // would send an operator to the pack rather than to their own configuration.
    const unconfigured = thrownBy(() => verifyPack(good, {})) as ReceiptError;
    expect(unconfigured.code).toBe('PACK_UNKNOWN_KEY');
    expect(unconfigured.message).toMatch(/no publicKey or resolveKey provided/u);
    expect(codeOf(() => verifyPack(new Uint8Array([0xff]), {}))).toBe('PACK_UNKNOWN_KEY');
    expect(codeOf(() => verifyPack(good, { publicKey: undefined, resolveKey: undefined }))).toBe('PACK_UNKNOWN_KEY');
    // Either one of the two designates, and a call that hands over both is answered by the pinned key, which is
    // the designation that says which single key the caller means.
    expect(answered(() => verifyPack(good, { publicKey: KEY.publicKey }))).toBe('accepted');
    expect(answered(() => verifyPack(good, { resolveKey: keySet([KEY]).resolveKey }))).toBe('accepted');
    expect(answered(() => verifyPack(good, { publicKey: KEY.publicKey, resolveKey: neverAsked() }))).toBe('accepted');
  });

  it('resolves the envelope key before it checks the signature that key is asked to carry', () => {
    // A pinned key keeps the answer it has always given, in the same words and with both kids quoted, which is
    // the report that sends an operator to the configuration rather than to the bytes.
    const pinned = thrownBy(() => verifyPack(good, { publicKey: OTHER.publicKey })) as ReceiptError;
    expect(pinned.code).toBe('PACK_KID_MISMATCH');
    expect(pinned.message).toMatch(/^the key handed to the reader does not match the kid the pack names: header kid=[0-9a-f]{64} key kid=[0-9a-f]{64}$/u);
    // A resolver is asked for the kid the header carries, which is the document's own choice, and the envelope
    // verifies under whatever that answers with.
    const set = keySet([KEY, OTHER]);
    expect(answered(() => verifyPack(good, { resolveKey: set.resolveKey }))).toBe('accepted');
    expect(set.asked[0], 'the resolver was not asked for the kid the header names').toBe(toHex(KEY.kid));
    // A kid it holds nothing for is refused rather than guessed at with some other key the caller owns, and the
    // refusal quotes the kid that went unanswered, which is the one fact the caller needs in order to retain it.
    const missing = thrownBy(() => verifyPack(good, { resolveKey: keySet([]).resolveKey })) as ReceiptError;
    expect(missing.code).toBe('PACK_UNKNOWN_KEY');
    expect(missing.message).toContain(`header kid=${toHex(KEY.kid)}`);
    // A key that names another kid is the same disagreement a pinned key is, and answers with its code rather
    // than letting the signature check report a wrong key as an edited document.
    expect(codeOf(() => verifyPack(good, { resolveKey: () => OTHER.publicKey }))).toBe('PACK_KID_MISMATCH');
    // And resolution precedes the signature itself: these bytes carry one flipped bit of the envelope's
    // signature, so a reader with no key for the kid they name says that, and only a reader holding the key
    // reaches an answer about the mutation.
    const tampered = new Uint8Array(good);
    tampered[tampered.length - 70] = (tampered[tampered.length - 70] ?? 0) ^ 0x01;
    expect(codeOf(() => verifyPack(tampered, { resolveKey: () => undefined }))).toBe('PACK_UNKNOWN_KEY');
    expect(codeOf(() => verifyPack(tampered, { publicKey: KEY.publicKey }))).toBe('INVALID_SIGNATURE');
  });

  it('refuses a document that is not a pack before any resolver is consulted', () => {
    // The ordering is the whole reason four signed containers carry four content types, and a resolver that
    // throws is the only proof of it that cannot be read the wrong way: had the reader reached a caller's key
    // set for any document below, the case would fail with that exception instead of with a code.
    const payload = encodeCanonical(manifestMap(manifestValue()));
    for (const [name, contentType] of [
      ['a receipt', 'ashaveri/receipt'],
      ['an export', EXPORT_CONTENT_TYPE],
      ['a deployment manifest', 'ashaveri/deployment-manifest'],
    ] as const) {
      const thrown = thrownBy(() => verifyPack(seal(payload, KEY, packHeader(KEY.kid, contentType)), { resolveKey: neverAsked() })) as ReceiptError;
      expect(thrown, `${name} was read as a pack`).toBeInstanceOf(ReceiptError);
      expect(thrown.code, `${name} answered another code`).toBe('PACK_BAD_HEADER');
      expect(thrown.message, `${name} did not name its content type`).toContain(`typ=${contentType}`);
    }
    // The same three through the bytes a reader would actually meet: a real receipt from this package's own
    // writer and a real sealed deployment manifest, each carrying its own type.
    expect(codeOf(() => verifyPack(issueReceipt(receiptPayload(BASE, 1), KEY), { resolveKey: neverAsked() }))).toBe('PACK_BAD_HEADER');
    expect(codeOf(() => verifyPack(sealDeploymentManifest(bytesOf('{"v":1}'), KEY), { resolveKey: neverAsked() }))).toBe('PACK_BAD_HEADER');
    // Nothing else is consulted either: a header the format does not accept is refused without a key, so a
    // resolver is never the thing that decides what a caller hears about a document it should not have opened.
    const untyped = packHeader(KEY.kid);
    untyped.delete(COSE_HEADER_CONTENT_TYPE);
    expect(codeOf(() => verifyPack(seal(payload, KEY, untyped), { resolveKey: neverAsked() }))).toBe('PACK_BAD_HEADER');
  });

  it('verifies a pack whose span crosses a key rotation against the keys the caller retained', () => {
    const bytes = signPack(rotatedManifest(2), KEY);
    const retained = keySet([KEY, OTHER]);
    const read = verifyPack(bytes, { resolveKey: retained.resolveKey });
    // The same run, in the order the links put it, with the envelope verified under the key that is current.
    expect(read.outcome.walked.map((one) => one.item.id)).toEqual(['receipt-0', 'receipt-1', 'receipt-2']);
    expect(toHex(read.header.kid)).toBe(toHex(KEY.kid));
    // Each item was checked against the key its own header names, and two of the three are not the key the
    // envelope answered to. That is the rotation, and it is the pack this reader could not verify at all.
    expect(read.outcome.walked.map((one) => toHex(one.receipt.header.kid))).toEqual([toHex(OTHER.kid), toHex(OTHER.kid), toHex(KEY.kid)]);
    for (const one of read.outcome.walked) {
      expect(one.receipt.payload.iat).toBe(one.item.iat);
    }
    // Asked once for the envelope and once for each item, in the order the originals were read, and never for a
    // kid this document does not name.
    expect(retained.asked).toEqual([toHex(KEY.kid), toHex(OTHER.kid), toHex(OTHER.kid), toHex(KEY.kid)]);
    // A rotation of one receipt rather than two is the same case with the line moved, and a pack that never
    // rotated reads under either designation, which is the single-key path keeping its present answer.
    expect(answered(() => verifyPack(signPack(rotatedManifest(1), KEY), both()))).toBe('accepted');
    expect(answered(() => verifyPack(good, { publicKey: KEY.publicKey }))).toBe('accepted');
    // One pinned key on the rotation-spanning bytes is the answer this reader gave before it resolved anything,
    // and it names the item it could not verify rather than the pack: the old behaviour, preserved.
    const single = thrownBy(() => verifyPack(bytes, { publicKey: KEY.publicKey })) as ReceiptError;
    expect(single.code).toBe('PACK_RECEIPT_INVALID');
    expect(single.message).toMatch(/receipt-0 answers KID_MISMATCH/u);
    // Reading the same pack from the other side of the rotation does not work either, and does not pretend to:
    // the envelope names the current key, and that disagreement is answered at the envelope, where the reader
    // is refused before any of the receipts it could have read is reported on.
    const retiredOnly = thrownBy(() => verifyPack(bytes, { resolveKey: keySet([OTHER]).resolveKey })) as ReceiptError;
    expect(retiredOnly.code).toBe('PACK_UNKNOWN_KEY');
    expect(retiredOnly.message).toContain(`header kid=${toHex(KEY.kid)}`);
    expect(codeOf(() => verifyPack(bytes, { publicKey: OTHER.publicKey }))).toBe('PACK_KID_MISMATCH');
  });

  it('keeps an item key the caller does not hold apart from a refusal about an original', () => {
    const bytes = signPack(rotatedManifest(2), KEY);
    // The retained set reaches the current epoch and not the retired one. The envelope verifies and the walk
    // would close, and what stopped the reader is a kid nobody answered, which is a caller holding too few keys
    // and not a pack carrying something other than the receipts it claims.
    const partial = thrownBy(() => verifyPack(bytes, { resolveKey: keySet([KEY]).resolveKey })) as ReceiptError;
    expect(partial.code).toBe('PACK_UNKNOWN_KEY');
    expect(partial.code).not.toBe('PACK_RECEIPT_INVALID');
    expect(partial.message).toMatch(/receipt-0 names a kid the reader was given no key for/u);
    // The three faults a caller meets on an item, kept apart because the actions are three: go and retain the
    // key the manifest names, refuse this pack, and refuse this pack for one named reason.
    const misled = new Map<string, Uint8Array>([
      [toHex(KEY.kid), KEY.publicKey],
      [toHex(OTHER.kid), signingKeyFromSeed(new Uint8Array(32).fill(21)).publicKey],
    ]);
    const wrongKey = thrownBy(() => verifyPack(bytes, { resolveKey: (kid) => misled.get(toHex(kid)) })) as ReceiptError;
    expect(wrongKey.code).toBe('PACK_RECEIPT_INVALID');
    expect(wrongKey.message).toMatch(/receipt-0 answers KID_MISMATCH/u);
    const run = chained(ENTRIES);
    const junk = manifestValue({
      items: [{ id: 'receipt-0', iat: BASE, prov: 'fixture', prev: run.items[0]!.prev, receipt: bytesOf('not a receipt at all') }, ...run.items.slice(1)],
    });
    const edited = thrownBy(() => verifyPack(signPack(junk, KEY), { resolveKey: keySet([KEY]).resolveKey })) as ReceiptError;
    expect(edited.code).toBe('PACK_RECEIPT_INVALID');
    expect(edited.message).toMatch(/receipt-0 answers/u);
  });

  it('leaves the stamp equality and both halves of the chain check where they were', () => {
    const rotated = rotatedManifest(2);
    // An item chained under a stamp its own receipt does not attest, with its successor's link recomputed so
    // the run still closes at the signed head, is refused by the equality rather than by the walk, under a
    // resolver exactly as under one pinned key.
    const lied: PackItem[] = rotated.items.map((one, index) => {
      if (index === 1) return { ...one, iat: one.iat + 1 };
      if (index === 2) return { ...one, prev: framedDigest({ ...rotated.items[1]!, iat: rotated.items[1]!.iat + 1 }) };
      return one;
    });
    const stamp = thrownBy(() => verifyPack(signPack({ ...rotated, items: lied }, KEY), both())) as ReceiptError;
    expect(stamp.code).toBe('PACK_RECEIPT_STAMP_MISMATCH');
    expect(stamp.message).toMatch(/receipt-1 is chained under/u);
    // The first half of the walk: a record lifted out of the middle stops the run short of the head.
    const gap = thrownBy(() => verifyPack(signPack({ ...rotated, items: [rotated.items[0]!, rotated.items[2]!] }, KEY), both())) as ReceiptError;
    expect(gap.code).toBe('PACK_CHAIN_BROKEN');
    // The second half, which is the one with eyes for a receipt parked beside a span it is not part of.
    const parked: PackItem = { id: 'parked', iat: BASE + 1, prov: 'fixture', prev: sha256(bytesOf('another chain entirely')), receipt: issueReceipt(receiptPayload(BASE + 1, 9), OTHER) };
    const unreached = thrownBy(() => verifyPack(signPack({ ...rotated, items: [...rotated.items, parked] }, KEY), both())) as ReceiptError;
    expect(unreached.code).toBe('PACK_ITEM_UNREACHED');
    expect(unreached.message).toMatch(/parked/u);
    // The control, which is the same three items whole and the same key set.
    expect(answered(() => verifyPack(signPack(rotated, KEY), both()))).toBe('accepted');
  });
});
