import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256 } from '@noble/hashes/sha2.js';
import type { SigningKey, ReceiptJson } from '@ashaveri/receipt';

const DATA = join(dirname(fileURLToPath(import.meta.url)), '..', 'data');

/** One item of a receipt's `itm`, as its row states it: the instant, the digest, and the bytes. */
export interface ReceiptItemColumn {
  t: number;
  d: string;
  bytesBase64Url: string;
  byteLength: number;
}

/** One slot of an anchor, in the spelling the row states it in: a label, then a digest or a reason. */
export interface ReceiptAnchorSlotColumn {
  p: string;
  d?: string;
  r?: string;
}

/** The position a refusal row states, the member it quotes where the reader quotes one, and the claim. */
export interface ReceiptFaultColumn {
  at: string;
  member?: string;
  states: string;
}

/**
 * One published receipt and everything its row states about it.
 *
 * The columns past `expected` are stated on a row exactly where the document carries what they describe,
 * which is why a row can state no `items`: the payload it publishes names no item list. `expected` is the
 * verdict the key-bearing reader owes the bytes and `keyless` the verdict the reader with no key in hand
 * owes them, which are two answers a port has to get right separately.
 */
export interface ReceiptFixtureRow {
  name: string;
  path: string;
  digestSha256: string;
  expected: string;
  keyless?: string;
  v?: 1 | 2 | 3;
  marking?: string;
  contentType?: string;
  response?: string;
  assembledFrom?: string[];
  responseBase64Url?: string;
  responseByteLength?: number;
  items?: ReceiptItemColumn[];
  sd?: { name: string; unc?: number | null };
  /**
   * The metering pair the document carries: the two figures the serving stack reported, or two `null`s that
   * it reported none. Present on the rows published to state a metering state of their own, which is the
   * absence beside the row that reports the same response and the half pair refused beside both, and on no
   * row whose metering is the pair every row of this suite began by carrying.
   */
  tok?: { p: number | null; c: number | null };
  cva?: { col: ReceiptAnchorSlotColumn; val: ReceiptAnchorSlotColumn };
  /**
   * The arm of `enc` the document carries: the label that decides which member list stands behind the map,
   * and the key the arm that names one holds, spelled in unpadded base64url. Present on a row exactly where
   * its bytes carry the member, which is every row at the newer version except the one published to state
   * that the member is missing, and the one row at the older number that carries it anyway.
   */
  enc?: { sch: string; pkBase64Url?: string };
  /**
   * The verdict the shipped client path gives this document under each posture the policy field
   * `minAnchorSlotsHeld` can take, stated in the order `null`, `1`, `2`: no demand named, a demand of one
   * held slot, a demand of both. Present on a row exactly where the client reaches the anchor its document
   * carries, which is every row this suite publishes an accepted answer for.
   */
  handover?: { minAnchorSlotsHeld: number | null; verdict: string }[];
  fault?: ReceiptFaultColumn;
  note?: string;
}

/** What the suite says its own columns mean, published beside the rows rather than only in prose. */
export interface ReceiptFixtureLayout {
  verdictFields: string[];
  readers: { keyless: string; keyBearing: string };
  columns: Record<string, string>;
  encodings: string;
}

export interface FixtureManifest {
  version: number;
  generatedBy: string;
  cddl: string;
  fixtures: ReceiptFixtureRow[];
  layout?: ReceiptFixtureLayout;
}

export interface ReceiptFixture {
  name: string;
  bytes: Uint8Array;
  digest: Uint8Array;
  json: ReceiptJson | null;
}

export function loadManifest(): FixtureManifest {
  return JSON.parse(readFileSync(join(DATA, 'manifest.json'), 'utf8')) as FixtureManifest;
}

export function loadReceiptFixture(name: string): ReceiptFixture {
  const manifest = loadManifest();
  const entry = manifest.fixtures.find((f) => f.name === name);
  if (!entry) throw new Error(`unknown fixture: ${name}`);
  const bytes = new Uint8Array(readFileSync(join(DATA, entry.path)));
  const digest = sha256(bytes);
  const expected = Buffer.from(entry.digestSha256, 'hex');
  if (!Buffer.from(digest).equals(expected)) {
    throw new Error(`fixture ${name} does not match its manifest digest (regenerate with pnpm generate)`);
  }
  let json: ReceiptJson | null = null;
  const jsonPath = join(DATA, entry.path.replace(/\.cbor$/, '.json'));
  try {
    json = JSON.parse(readFileSync(jsonPath, 'utf8')) as ReceiptJson;
  } catch {
    json = null;
  }
  return { name, bytes, digest, json };
}

export interface FixtureKeyFile {
  description: string;
  privateKey: string;
  publicKey: string;
  kid: string;
}

export function loadFixtureKey(): SigningKey {
  const parsed = JSON.parse(readFileSync(join(DATA, 'keys', 'receipt-key-v1.json'), 'utf8')) as FixtureKeyFile;
  return {
    privateKey: new Uint8Array(Buffer.from(parsed.privateKey, 'hex')),
    publicKey: new Uint8Array(Buffer.from(parsed.publicKey, 'hex')),
    kid: new Uint8Array(Buffer.from(parsed.kid, 'hex')),
  };
}

export { DATA };

export interface PopVector {
  name: string;
  note: string;
  fields: {
    ts: number;
    nonce: string;
    method: string;
    target: string;
    bodyBase64Url: string;
    bodyDigestHex: string;
  };
  signingString: string;
  authorization: string;
}

export interface PopVectorFile {
  version: 1;
  description: string;
  scheme: string;
  separator: string;
  emptyBodySha256Hex: string;
  key: { id: string; privateKeyHex: string; publicKeyHex: string };
  vectors: PopVector[];
}

export function loadPopVectors(): PopVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'pop-v1.json'), 'utf8')) as PopVectorFile;
}

/** What a digest vector states about the digest it publishes, and the bytes it is taken over. */
export interface DigestRule {
  receiptField: string;
  algorithm: string;
  input: string;
  encoding: string;
  computedBefore: string;
}

export interface RequestVector {
  name: string;
  note: string;
  bodyBase64Url: string;
  bodyByteLength: number;
  reqHex: string;
}

export interface RequestVectorFile {
  version: number;
  description: string;
  rule: DigestRule;
  vectors: RequestVector[];
}

/** The request-body digests a receipt claims in `req`. */
export function loadReqVectors(): RequestVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'req-v1.json'), 'utf8')) as RequestVectorFile;
}

export interface ResponseVector {
  name: string;
  note: string;
  contentType: string;
  /** The name of the entry in `req-v1.json` carrying the request these bytes answered. */
  request: string;
  requestBase64Url: string;
  /** The response as it was written, piece by piece, which for a stream is not one piece. */
  chunksBase64Url: string[];
  responseBase64Url: string;
  responseByteLength: number;
  resHex: string;
}

export interface ResponseVectorFile {
  version: number;
  description: string;
  rule: DigestRule;
  framing: {
    contentType: string;
    fieldPrefix: string;
    frameSeparator: string;
    terminator: string;
    note: string;
  };
  vectors: ResponseVector[];
}

/** The response-body digests a receipt claims in `res`, framed bytes included. */
export function loadResVectors(): ResponseVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'res-v1.json'), 'utf8')) as ResponseVectorFile;
}

/** What one retirement recorded, in the two places the record layout keeps it. */
export interface ChainTrimPayload {
  seamHex: string;
  byAge: number;
  byCount: number;
  maxAgeSeconds: number;
  maxCount: number;
}

/** One record of a store file, field by field, with its own bytes beside it. */
export interface ChainRecord {
  /** Where the frame starts in the file image, in bytes from the file's first byte. */
  offset: number;
  kind: number;
  length: number;
  frameByteLength: number;
  prevHex: string;
  iat: number;
  id: string;
  payloadBase64Url: string;
  digestHex: string;
  frameBase64Url: string;
  trim?: ChainTrimPayload;
}

export interface ChainPut {
  id: string;
  iat: number;
  payloadBase64Url: string;
}

export interface ChainTrimEvent {
  at: number;
  byAge: number;
  byCount: number;
  under: { maxAgeSeconds?: number; maxCount?: number };
}

/** What a reader reports about a store file, beside the bytes the file holds. */
export interface ChainStateVector {
  anchorHex: string;
  retired: { byAge: number; byCount: number; trims: ChainTrimEvent[] };
}

export interface ChainScenario {
  name: string;
  note: string;
  retention?: { maxAgeSeconds?: number; maxCount?: number };
  clockSeconds: number;
  puts: ChainPut[];
  fileBase64Url: string;
  fileByteLength: number;
  records: ChainRecord[];
  headHex: string;
  window: { from: number; to: number; count: number };
  served: Record<string, string>;
  chainState: ChainStateVector;
}

/** A file image no store wrote, and the refusal the reader answers it with. */
export interface ChainRefusal {
  name: string;
  note: string;
  tamper: Record<string, unknown>;
  imageBase64Url: string;
  imageByteLength: number;
  /**
   * The receipt kind the opening that gives this refusal writes. Absent means the receipt kind, which is
   * the layout every other image in this file is read under, and which no row states twice: a refusal
   * between a file and a configuration is only reproducible with the configuration named.
   */
  openedWith?: { kind: 'receipt' } | { kind: 'bounded'; boundSeconds: number };
  code: string;
  message: string;
}

/** Two records with an interrupted append at the tail, and what a reader makes of them. */
export interface ChainTail {
  name: string;
  note: string;
  /** The scenario whose image was cut, and how many bytes came off its end. */
  of: string;
  cutBytes: number;
  imageBase64Url: string;
  headHex: string;
  repairedImageBase64Url: string;
  served: Record<string, string>;
  unserved: string[];
  next: ChainPut;
  imageAfterNextBase64Url: string;
  recordsAfterNext: ChainRecord[];
}

export interface ChainVectorFile {
  version: number;
  description: string;
  layout: {
    file: string;
    record: string;
    lengthCovers: string;
    digestInput: string;
    digest: string;
    integers: string;
    kinds: { receipt: number; trim: number; bounded: number };
    receiptPayload: string;
    boundedPayload: string;
    trimPayload: string;
    notes: string[];
  };
  scenarios: ChainScenario[];
  tails: ChainTail[];
  refusals: ChainRefusal[];
}

/** The receipt store record format, as file images and the state a reader derives from them. */
export function loadChainVectors(): ChainVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'chain-v1.json'), 'utf8')) as ChainVectorFile;
}

/** One marking case: the bytes a reader holds, the span its receipt attests, and the verdict. */
export interface MarkingVector {
  name: string;
  note: string;
  shape: 'buffered' | 'streamed';
  sch: string;
  responseBase64Url: string;
  responseByteLength: number;
  /** The span whose digest the receipt carries in `mk.d`. The empty string is the region of `none`. */
  attestedRegionBase64Url: string;
  attestedRegionByteLength: number;
  /** What the published rule locates, or null where it locates no single region. */
  foundRegionBase64Url: string | null;
  foundRegionByteLength: number | null;
  dHex: string;
  expected: string;
}

export interface MarkingVectorFile {
  version: number;
  description: string;
  rule: {
    registry: string;
    executable: string;
    schemes: string[];
    digestField: string;
    algorithm: string;
    input: string;
    candidates: string;
    member: { name: string; sch: string; gen: string; at: number; note: string };
    encodings: string;
    note: string;
  };
  vectors: MarkingVector[];
}

/** The marked region a receipt digests in `mk.d`, for both response shapes, and its refusals. */
export function loadMarkingVectors(): MarkingVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'marking-v1.json'), 'utf8')) as MarkingVectorFile;
}

/** One disclosure record case: the bytes the writer made, and the verdict the reader owes them. */
export interface DisclosureRecordVector {
  name: string;
  note: string;
  /** `verify-ok`, or the code the refusal answers with. */
  expected: string;
  recordBase64Url: string;
  recordByteLength: number;
  fault?: { at: string; states: string };
}

export interface DisclosureRecordVectorFile {
  version: number;
  description: string;
  rule: {
    registry: string;
    reader: string;
    writer: string;
    dutyPointers: string[];
    dutyCitations: Record<string, string>;
    limits: string;
    contentPath: { response: string; responseBase64Url: string; note: string };
    realContentPath: {
      start: string;
      startBase64Url: string;
      recordedBy: string;
      note: string;
      /** One step of a recorded run through an application, with the bytes that step produced. */
      stages: Array<{
        name: string;
        application: string;
        applicationVersion: string;
        outcome: string;
        note: string;
        outputBase64Url?: string;
        outputSha256?: string;
      }>;
    };
    transformations: Array<{ name: string; implemented: boolean; note: string }>;
    encodings: string;
  };
  vectors: DisclosureRecordVector[];
}

/** The disclosure record beside the marking region, and the refusals its strict reader owes. */
export function loadDisclosureRecordVectors(): DisclosureRecordVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'disclosure-record-v1.json'), 'utf8')) as DisclosureRecordVectorFile;
}

/** One model inventory parse case: the bytes the writer made, and the verdict the reader owes them. */
export interface ModelInventoryVector {
  name: string;
  note: string;
  /** `verify-ok`, or the code the refusal answers with. */
  expected: string;
  recordBase64Url: string;
  recordByteLength: number;
  fault?: { at: string; states: string };
}

/** One bound case: the record beside the manifest bytes it designates, and the verdict the verifying door owes the pair. */
export interface ModelInventoryBoundCase {
  name: string;
  note: string;
  /** `verify-ok`, or the code the refusal answers with. */
  expected: string;
  recordBase64Url: string;
  manifestBase64Url: string;
  publicKeyBase64Url?: string;
  sealed?: boolean;
  authenticated?: boolean;
}

export interface ModelInventoryVectorFile {
  version: number;
  description: string;
  rule: {
    registry: string;
    reader: string;
    verifier: string;
    writer: string;
    pointers: string[];
    pointerCitations: Record<string, string>;
    limits: string;
    boundModelFields: string[];
    assertedModelFields: string[];
    appSource: {
      cut: string;
      cutSha256: string;
      instrument: string;
      version: string;
      status: string;
      commencement: string;
      commencementBasis: string;
      application: string;
      inForceContext: string;
      archivedSources: Array<{ file: string; sha256: string }>;
      note: string;
    };
    manifest: { row: string; documentBase64Url: string; publicKeyBase64Url: string; note: string };
    exportRide: { exportBase64Url: string; publicKeyBase64Url: string; itemId: string; note: string };
    encodings: string;
  };
  vectors: ModelInventoryVector[];
  boundCases: ModelInventoryBoundCase[];
}

/** The model inventory record, its refusals, and the bound cases beside the manifests they designate. */
export function loadModelInventoryVectors(): ModelInventoryVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'model-inventory-v1.json'), 'utf8')) as ModelInventoryVectorFile;
}

/** One hold record layout case: the bytes the writer made, and the verdict the reader owes them. */
export interface HoldVector {
  name: string;
  note: string;
  /** `verify-ok`, or the code the refusal answers with. */
  expected: string;
  recordBase64Url: string;
  recordByteLength: number;
  fault?: { at: string; states: string };
}

/** One consultation case: the holds one shipped door was handed, the call it was given, and the answer it gave. */
export interface HoldConsultationVector {
  name: string;
  note: string;
  /** Which of the three shipped doors answered this row. */
  door: 'erasure' | 'active' | 'coverage';
  /**
   * The answer the door named in `door` gave. `verify-ok` or `HOLD_ERASURE_REFUSED` at the erasure door,
   * `active` or `inactive` at the reach door, and `covers` or `does-not-cover` at the window door.
   */
  expected: string;
  /** The holds as the bytes a reader is handed them in, in the order the door scans them. */
  holdsBase64Url: string[];
  call: { at: number; credential?: string; iat?: number };
}

export interface HoldVectorFile {
  version: number;
  description: string;
  rule: {
    registry: string;
    reader: string;
    writer: string;
    consultations: { active: string; coverage: string; erasure: string };
    doors: string;
    versions: number[];
    members: string[];
    windowMembers: string[];
    limits: string;
    textMaxUnits: number;
    instants: {
      issue: number;
      windowFrom: number;
      windowTo: number;
      released: number;
      receiptFixtureStamp: number;
      note: string;
    };
    unsigned: string;
    encodings: string;
  };
  vectors: HoldVector[];
  consultations: HoldConsultationVector[];
}

/** The hold record, the refusals its strict reader owes, and the answers its three consultation doors give. */
export function loadHoldVectors(): HoldVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'hold-v1.json'), 'utf8')) as HoldVectorFile;
}

/** One incident bundle layout case: the bytes the writer made, and the verdict the layout door owes them. */
export interface IncidentBundleVector {
  name: string;
  note: string;
  /** `verify-ok`, or the code the refusal answers with. */
  expected: string;
  recordBase64Url: string;
  recordByteLength: number;
  fault?: { at: string; states: string };
}

/** One verification case: the bundle beside the hold bytes it is handed, and the answer the verifying door gave. */
export interface IncidentBundleVerifyCase {
  name: string;
  note: string;
  /**
   * The answer the verifying door gave. `verify-ok` or one of `INCIDENT_BUNDLE_BOUND_DISAGREES`,
   * `INCIDENT_BUNDLE_HOLD_MISMATCH` and `INCIDENT_BUNDLE_HOLD_UNREADABLE`: a pair agreeing, a copied field
   * contradicting the designated hold, bytes that are not the record's hold, and a designated document the
   * hold reader cannot read.
   */
  expected: string;
  recordBase64Url: string;
  /** The hold-family row these bytes come from, so a reader can see which published record was handed. */
  holdRow: string;
  holdBase64Url: string;
  /** Where the record and the designated hold disagree, on the cases that say so. */
  disagree?: { at: string; states: string; binds: string };
}

export interface IncidentBundleVectorFile {
  version: number;
  description: string;
  rule: {
    registry: string;
    reader: string;
    verifier: string;
    writer: string;
    doors: string;
    versions: number[];
    members: string[];
    incidentMembers: string[];
    holdMembers: string[];
    windowMembers: string[];
    floorMembers: string[];
    pointers: string[];
    pointerCitations: Record<string, string>;
    limits: string;
    textMaxUnits: number;
    boundFields: string[];
    assertedFields: string[];
    floor: { incidentAt: number; days: number; preserveUntil: number; daysMax: number; note: string };
    instants: {
      assembly: number;
      incidentAt: number;
      holdIssue: number;
      windowFrom: number;
      windowTo: number | null;
      receiptFixtureStamp: number;
      note: string;
    };
    hold: { row: string; recordBase64Url: string; note: string };
    unsigned: string;
    exportRide: {
      exportBase64Url: string;
      publicKeyBase64Url: string;
      receiptItemIds: string[];
      holdItemId: string;
      bundleItemId: string;
      walkedItemIds: string[];
      floor: number;
      note: string;
    };
    encodings: string;
  };
  vectors: IncidentBundleVector[];
  verifyCases: IncidentBundleVerifyCase[];
}

/**
 * The incident preservation bundle, the refusals its strict reader owes, the answers its verifying door
 * gives beside the hold bytes it designates, and the export ride that carries both records.
 */
export function loadIncidentBundleVectors(): IncidentBundleVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'incident-bundle-v1.json'), 'utf8')) as IncidentBundleVectorFile;
}

/** What a reader is handed beside an export document: companion files, endpoints, and the key it uses. */
export interface ExportReadArguments {
  companions?: Array<{ name: string; bytesBase64Url: string }>;
  expectedAnchorHex?: string;
  expectedHeadHex?: string;
  keySeed?: number;
}

/** One export document, the arguments for reading it, and the verdict a conforming reader owes it. */
export interface ExportVector {
  name: string;
  note: string;
  /** The whole COSE_Sign1, sealed, unpadded base64url. */
  documentBase64Url: string;
  documentByteLength: number;
  read: ExportReadArguments;
  /** `verify-ok`, or the code the refusal answers with. */
  verdict: string;
  /** The item a refusal names, where the code reports by naming one. */
  item?: string;
  /** Which arm of the collection a passing read reports. */
  outcome?: 'anchored' | 'plain' | 'void';
  /** The order a passing walk reaches, which is the links and not the array. */
  walk?: string[];
  /** The one position a fault case moved. */
  edited?: string;
}

export interface ExportCrossReadingCase {
  name: string;
  note: string;
  /** The export manifest projected as its own twin describes it, for the pack side of the pair. */
  manifest?: Record<string, unknown>;
  /** A pack document, sealed, for the export side of the pair. */
  documentBase64Url?: string;
  expected: string;
}

export interface ExportVectorFile {
  version: number;
  description: string;
  layout: {
    format: string;
    twin: string;
    document: string;
    reader: string;
    contentType: string;
    headerLabels: { alg: number; typ: number; kid: number };
    framing: string;
    recordDigest: string;
    itemDigest: string;
    /** The whole rule the reader enforces over a collection arm's provenance member and its reduction, three values to one. */
    provenanceRule: string;
    manifestFields: string[];
    collectionArms: string[];
    originalArms: string[];
    encodings: string;
    anchor: string;
    assembled: string;
    verdictFields: string[];
    codes: string[];
    key: { publicKeyHex: string; seed: string; note: string };
  };
  vectors: ExportVector[];
  crossReading: { note: string; cases: ExportCrossReadingCase[] };
}

/** The technical export envelope: whole documents, the reads they are given, and their verdicts. */
export function loadExportVectors(): ExportVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'export-v1.json'), 'utf8')) as ExportVectorFile;
}

/**
 * The `layout.keyMaterial` role of the one key whose duty is signing the manifests a reader designates.
 *
 * It is published rather than restated because three readers of this suite weigh it: the generator that
 * writes the rows, the test that reads them back, and the command-edge test that names a designation by it,
 * and a copy in each of them is a fact that can disagree with the file it is supposed to be read from.
 */
export const MANIFEST_SIGNER_ROLE = 'signs the manifests a reader designates';

/** The keys a row designates for signing manifests: an id, and the public half pinned under it. */
export interface DesignatedManifestKey {
  kid: string;
  publicKeyBase64Url: string;
}

/** What a client reports about the bytes it read, beside the code it answered with. */
export interface SealedManifestAuthentication {
  sealed: boolean;
  authenticated: boolean;
  kid: string | null;
  demanded: boolean;
  advisory: boolean;
}

/** One receipt's claim about its key and moment, in the spelling the shipped rule takes. */
export interface ManifestEpochClaimRow {
  claim: { kid: string; epoch: number; issuedAt: number };
  ok: boolean;
  code?: string;
  basis?: 'windows' | 'current-epoch';
  superseded?: boolean;
  validFrom?: number | null;
  validTo?: number | null;
}

/**
 * One case: the bytes handed to a reader, the keys it designates, what the client answers, and what the
 * envelope reader answers underneath that.
 */
export interface SealedManifestVector {
  name: string;
  note: string;
  /** The document as served, sealed or plain, unpadded base64url. */
  documentBase64Url: string;
  documentByteLength: number;
  read: { designates: DesignatedManifestKey[] };
  /** `verify-ok`, or the code the client path answers with. */
  verdict: string;
  /** `verify-ok`, `not-sealed`, or the code the envelope reader answers with. */
  seal: string;
  authentication?: SealedManifestAuthentication;
  /** The document as the client's parser leaves it, members in the order the parser builds them. */
  parsed?: Record<string, unknown>;
  /** Members a version does not name, which must appear nowhere in `parsed`. */
  dropped?: string[];
  /** The one position a fault case moved. */
  edited?: string;
  reveal?: {
    contextString: string;
    externalAadBase64Url: string;
    protectedHeaderBase64Url: string;
    payloadBase64Url: string;
    payloadByteLength: number;
    payloadSha256Hex: string;
    signatureHex: string;
    sigStructureHex: string;
    headerLabels: { label: number; name: string; value: string | number }[];
  };
  claims?: ManifestEpochClaimRow[];
}

export interface SealedManifestVectorFile {
  version: number;
  description: string;
  layout: {
    format: string;
    twin: string;
    prose: string;
    contentType: string;
    reader: string;
    envelopeReader: string;
    /** The digest a declared history states beside its first entry, written out so a port holds one number. */
    genesisPrev: string;
    /** The text that digest is taken over, and the members every row contributes to a digest, in order. */
    genesisRendering: string;
    chainMembers: string[];
    chainRendering: string;
    chainWriter: string;
    codes: string[];
    verdictFields: string[];
    authenticationFields: string[];
    keyMaterial: Array<{
      id: string;
      seed: string;
      kidHex: string;
      publicKeyHex: string;
      publicKeyBase64Url: string;
      role: string;
    }>;
    [key: string]: unknown;
  };
  vectors: SealedManifestVector[];
  crossReading: { note: string; cases: Array<{ name: string; documentBase64Url: string; expected: string }> };
}

/** The sealed deployment manifest: both served shapes, the designations, and the verdicts owed them. */
export function loadSealedManifestVectors(): SealedManifestVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'manifest-v1.json'), 'utf8')) as SealedManifestVectorFile;
}

/** How a row hands the pack reader its keys: the one key pinned, or the set a resolver answers from. */
export interface PackDesignation {
  pinned?: string;
  retained?: DesignatedManifestKey[];
}

/** One record of a run this suite frames: the predecessor it names and the digest the framing gave back. */
export interface PackRecordRow {
  position: number;
  id: string;
  iat: number;
  prevHex: string;
  receiptByteLength: number;
  digestHex: string;
}

/** One step of a walk whose stamps run against the links, as the reader reports it and never refuses it. */
export interface PackOrderingRow {
  kind: string;
  from: string;
  to: string;
  fromIat: number;
  toIat: number;
}

/**
 * One case: the pack bytes handed to a reader, the designation it is given, what `verifyPack` answers, and what
 * `decodePack` answers for the same bytes with no key in hand.
 */
export interface PackVector {
  name: string;
  note: string;
  /** The sealed pack, unpadded base64url. */
  documentBase64Url: string;
  documentByteLength: number;
  read: PackDesignation;
  /** `verify-ok`, or the code `verifyPack` answers with. */
  verdict: string;
  /** `verify-ok`, or the code `decodePack` answers with before any key is consulted. */
  structural: string;
  /** The run the links reached, in that order. */
  walk?: string[];
  /** The steps where the stamps disagree with the links, empty where they agree. */
  ordering?: PackOrderingRow[];
  /** The window the manifest states, where the row is about the window. */
  span?: { from: number; to: number };
  /** The item a refusal names, where the code reports by naming one. */
  item?: string;
  /** The one position a fault case moved. */
  edited?: string;
}

export interface PackVectorFile {
  version: number;
  description: string;
  layout: {
    format: string;
    twin: string;
    /** The standalone statement of this container, which its own document test holds to the twin. */
    document: string;
    prose: string;
    contentType: string;
    writer: string;
    reader: string;
    headerLabels: { alg: number; typ: number; kid: number };
    codes: string[];
    verdictFields: string[];
    records: PackRecordRow[];
    /**
     * The framing of the run whose every held slot is answered by a reference, in the same rows as `records`. The
     * key keeps the name the run was published under while that pack carried the material itself; the member of
     * the file that names the row this table frames is `framingRule`, and the row is named there.
     */
    attachedRecords: PackRecordRow[];
    /** The whole rule the reader enforces over the reference list and the byte arm, with both ceilings as figures. */
    custodyRule: string;
    /** The whole rule the reader enforces over the provenance member and its reduction, three values to one. */
    provenanceRule: string;
    framingRule: string;
    keyMaterial: Array<{
      id: string;
      seed: string;
      kidHex: string;
      publicKeyHex: string;
      publicKeyBase64Url: string;
      role: string;
    }>;
    [key: string]: unknown;
  };
  vectors: PackVector[];
  crossReading: { note: string; cases: Array<{ name: string; documentBase64Url: string; expected: string }> };
}

/** The evidence pack: the shapes a deployment hands it over in, the designations, and both reader answers. */
export function loadPackVectors(): PackVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'pack-v1.json'), 'utf8')) as PackVectorFile;
}

/**
 * One record of the pack a redaction speaks about, in the order its links fix it, with the digest the pack's
 * own framing gives back and whether this redaction names it for removal.
 */
export interface RedactionRunRow {
  position: number;
  id: string;
  iat: number;
  prevHex: string;
  digestHex: string;
  namedForRemoval: boolean;
}

/**
 * One survivor: the predecessor its record carries in the pack, the predecessor the reduced chain used
 * instead, and the digest that came out. The two predecessor columns are equal for the first record of a run
 * and differ for every later one, which is the relinking stated as data.
 */
export interface RedactionRecordRow {
  position: number;
  id: string;
  iat: number;
  prevInPackHex: string;
  relinkedFromHex: string;
  digestHex: string;
  namedForRemoval: boolean;
}

/** What the command path answers for one row's pair: the code it prints, and the exit it leaves beside it. */
export interface RedactionCommandAnswer {
  code: string;
  exit: number;
}

/**
 * One case: the redaction bytes, the pack handed beside them, the designation the caller makes, and what the
 * reader's two entry points and the command answer over them. A row with no `packOf` is the reader that was
 * handed one document of the pair and is refused for that and nothing else.
 */
export interface RedactionVector {
  name: string;
  note: string;
  /** The sealed redaction manifest, unpadded base64url. */
  documentBase64Url: string;
  documentByteLength: number;
  /** The row of `pack-v1.json` the pack handed to the reader comes from, when one was handed. */
  packOf?: string;
  /** Stated when the handed pack is that row's bytes with one position moved, which is the only departure. */
  packEdited?: string;
  packBase64Url?: string;
  packByteLength?: number;
  read: PackDesignation;
  /** `verify-ok`, or the code `verifyRedaction` answers with. */
  verdict: string;
  /** `verify-ok`, or the code `decodeRedaction` answers with before any key or pack is consulted. */
  structural: string;
  /**
   * What `ashaveri verify-handover` answers for the same pair: `null` where it answers exactly what `verdict`
   * states, which is an exit of 0 on an accepted row and of 1 on a refusal, and the code and the exit beside it
   * where the command meets this fact one step earlier than the reader does.
   */
  command: RedactionCommandAnswer | null;
  /** The records that remain, in the order the pack's links reach them. */
  survivors?: string[];
  /** The head of the chain over the survivors, and the pack's own signed head, never equal on one row. */
  reducedHex?: string;
  originalHeadHex?: string;
  /** The id a refusal names, where the code reports by naming one. */
  item?: string;
  /** The one position a fault case moved. */
  edited?: string;
  /**
   * The hold records handed to `verifyRedaction` as its `holds` option, each one the whole document its writer
   * writes for a deployment's instruction, in the order the call hands them. Absent is the call that handed no
   * column at all, which is every row this suite published before the consultation existed; an empty list
   * states the same call in words and is a row of its own.
   */
  holdsBase64Url?: string[];
}

export interface RedactionVectorFile {
  version: number;
  description: string;
  layout: {
    format: string;
    twin: string;
    prose: string;
    contentType: string;
    reader: string;
    headerLabels: { alg: number; typ: number; kid: number };
    codes: string[];
    verdictFields: string[];
    run: RedactionRunRow[];
    records: RedactionRecordRow[];
    keyMaterial: Array<{
      id: string;
      seed: string;
      kidHex: string;
      publicKeyHex: string;
      publicKeyBase64Url: string;
      role: string;
    }>;
    [key: string]: unknown;
  };
  vectors: RedactionVector[];
  crossReading: { note: string; cases: Array<{ name: string; documentBase64Url: string; expected: string }> };
}

/** The redaction manifest: each pair of documents, both reader answers, and the chain over the survivors. */
export function loadRedactionVectors(): RedactionVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'redaction-v1.json'), 'utf8')) as RedactionVectorFile;
}

/** One position of a published document that the row states as the fault it refuses. */
export interface DestructionReceiptEditColumn {
  at: string;
  states: string;
}

export type DestructionReceiptKeyRole = 'signer' | 'destroyed' | 'another-callers-key' | 'an-earlier-epoch';

/** Explicit verification arguments, independent of the expected verdict. Null means not handed. */
export interface DestructionReceiptVerificationInput {
  key: DestructionReceiptKeyRole | null;
  objectBase64Url: string | null;
}

/** One destruction receipt case: the bytes a reader is handed, and the answers both shipped doors owe them. */
export interface DestructionReceiptVector {
  name: string;
  note: string;
  /** Which arm the row belongs to: an accepted document, or a refusal one of the doors names. */
  arm: 'accept' | 'refuse';
  /** What `decodeDestructionReceipt` answered with no key in hand, or `not-a-document` for the writer's rows. */
  structural: string;
  /** What `verifyDestructionReceipt` answered against the key the row designates. */
  expected: string;
  /** Absent exactly where the row states a refusal the writer gave rather than bytes a reader was handed. */
  documentBase64Url?: string;
  documentByteLength?: number;
  /** Required for every document row; null only for writer-only refusals. */
  verification: DestructionReceiptVerificationInput | null;
  edit?: DestructionReceiptEditColumn;
}

/** The registries and the reach rule the published document states about itself. */
export interface DestructionReceiptLayout {
  document: string;
  versions: number[];
  manifestMembers: string[];
  entryMembers: string[];
  copyClasses: string[];
  unreachableClasses: string[];
  objectKinds: string[];
  reachOutcomes: { reached: number; notReached: number };
  rule: string;
  writerRule: string;
  signingKeys: Array<{ role: DestructionReceiptKeyRole; label: string; kid: string }>;
  keyNote: string;
}

export interface DestructionReceiptVectorFile {
  version: number;
  description: string;
  layout: DestructionReceiptLayout;
  vectors: DestructionReceiptVector[];
}

/** The destruction receipt: each document, both reader answers, and the object bytes beside the rows that ask. */
export function loadDestructionReceiptVectors(): DestructionReceiptVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'destruction-receipt-v1.json'), 'utf8')) as DestructionReceiptVectorFile;
}

/** How a row designates a key to the inventory reader: one pinned key, a kid-indexed set, or neither. */
export interface EpochInventoryDesignation {
  pinned?: string;
  retained?: Record<string, string>;
  /**
   * The run's retention artifacts, unpadded base64url, in the order the call hands them. A row stating none is the
   * call that handed no manifest, which reads the document alone and claims nothing about held material.
   */
  presence?: string[];
}

export interface EpochInventoryVector {
  name: string;
  note: string;
  /** The sealed inventory document, unpadded base64url. */
  documentBase64Url: string;
  documentByteLength: number;
  read: EpochInventoryDesignation;
  /** `verify-ok`, or the code `verifyEpochInventory` answers with. */
  verdict: string;
  /** `verify-ok`, or the code `decodeEpochInventory` answers with before any key is consulted. */
  structural: string;
  /** The refusal sentence the shipped reader gave, published on every refusing row. */
  message?: string;
  /** What the reader reported back for a row it accepted: the run it put together and the summaries it read. */
  readback?: {
    runFiles: string[];
    statedFiles: string[];
    window: { from: number; to: number };
    continuous: boolean;
    breakFiles: string[];
    carried: boolean;
    shortFiles: string[];
  };
  /** Which of the two folded lists a row guards, on the rows that vector one of the twin guards. */
  site?: 'chain.breaks' | 'duty.short';
  /** Which guard of its site a refusing folded-list row reaches, named so the two sites can be compared guard for guard. */
  guard?: string;
  /** The one position a fault row moved. */
  edited?: string;
  /** The text edit a row was built by, beside the row whose text it edited. */
  edit?: { of: string; from: string; to: string };
  /** The honest document taken apart into the four pieces the format publishes. */
  reveal?: Record<string, unknown>;
}

export interface EpochInventoryVectorFile {
  version: number;
  description: string;
  layout: {
    format: string;
    twin: string;
    prose: string;
    contentType: string;
    reader: string;
    headerLabels: { alg: number; typ: number; kid: number };
    codes: string[];
    verdictFields: string[];
    /** The columns every row carries because they say which row and which document it is. */
    rowNamingFields: string[];
    keyMaterial: Array<{
      id: string;
      seed: string;
      kidHex: string;
      publicKeyHex: string;
      publicKeyBase64Url: string;
      role: string;
    }>;
    [key: string]: unknown;
  };
  vectors: EpochInventoryVector[];
}

/** The epoch inventory: each sealed document, both reader answers, and the run the reader put together. */
export function loadEpochInventoryVectors(): EpochInventoryVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'epoch-inventory-v1.json'), 'utf8')) as EpochInventoryVectorFile;
}

/** What the published reading concluded about one assessment row's coverage. */
export interface RetentionAssessmentCoverageVector {
  result: 'covered' | 'gap' | 'indeterminate';
  basis: 'sequence' | 'time';
  ranges: Array<{ from: number; to: number }>;
  reasons: string[];
}

/**
 * One whole assessment document and the outcome the published reading computed for it. The document is
 * published inline, as the object the reader is handed, because a scope and its evidence live inside the
 * members rather than in the spelling of the file holding them.
 */
export interface RetentionAssessmentVector {
  name: string;
  note: string;
  document: Record<string, unknown>;
  assessment: {
    outcome: 'met' | 'not-met' | 'indeterminate';
    coverage: RetentionAssessmentCoverageVector;
    reasons: string[];
  };
}

/** One document the shipped steps refuse, the step that refused it, and the sentence it gave. */
export interface RetentionAssessmentRefusal {
  name: string;
  note: string;
  document: Record<string, unknown>;
  stage: 'layout' | 'reading';
  code: string;
  message: string;
}

export interface RetentionAssessmentVectorFile {
  version: number;
  description: string;
  layout: {
    format: string;
    schema: string;
    reader: string;
    codes: string[];
    encodings: string;
    keyMaterial: string;
    notChecked: string;
  };
  vectors: RetentionAssessmentVector[];
  refusals: RetentionAssessmentRefusal[];
}

/** The retention assessment: whole documents, the outcome the reading computes, and the refusals. */
export function loadRetentionAssessmentVectors(): RetentionAssessmentVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'retention-assessment-v1.json'), 'utf8')) as RetentionAssessmentVectorFile;
}

/**
 * One accepted challenge row: the triple a published receipt states, the pre-image the rule builds from it,
 * and the digest that pre-image hashes to.
 *
 * The parts are published as bytes as well as by name, because the order is the fact a port has to get right
 * and a sentence about an order is not checkable against an implementation that read it differently.
 */
export interface ChallengeVector {
  name: string;
  note: string;
  /** The published receipt row the triple is read out of, as `<file>#<row>`. */
  document: string;
  arm: string;
  parts: string[];
  nonceBase64Url: string;
  /** Present on the arm that names a key and absent on the one that states there is none. */
  sessionKeyBase64Url?: string;
  /** `sha256` of the key above, the identifier the composite folds and a receipt header states as `kid`. */
  keyIdentifierBase64Url?: string;
  requestDigestHex: string;
  preImageBase64Url: string;
  preImageByteLength: number;
  digestHex: string;
  digestByteLength: number;
}

/** One wrong reading of the same document, the digest it presents, and the code the client path owes it. */
export interface ChallengeRefusal {
  name: string;
  note: string;
  document: string;
  wrongReading: string;
  presentedPreImageBase64Url: string;
  presentedDigestHex: string;
  statedDigestHex: string;
  code: string;
  notCode: string;
}

export interface ChallengeVectorFile {
  version: number;
  description: string;
  layout: {
    format: string;
    twin: string;
    reader: string;
    arms: string[];
    partOrder: string;
    challengeNonceIsNotTheSealNonce: string;
    owedPlatformCapture: string;
    encodings: string;
    verdictFields: string[];
    rowNamingFields: string[];
  };
  vectors: ChallengeVector[];
  refusals: ChallengeRefusal[];
}

/** The attestation challenge a receipt states, published as pre-image bytes and the digest they give. */
export function loadChallengeVectors(): ChallengeVectorFile {
  return JSON.parse(readFileSync(join(DATA, 'challenge-v1.json'), 'utf8')) as ChallengeVectorFile;
}

/**
 * This repository's synthetic vendor: the certificates, the signed documents and the served answer its suites build
 * rather than capture. It is exported from this entry rather than left inside one package's test directory,
 * because the collateral cases, this package's own pack generator and the CLI's offline proof each reach it from
 * a different package, and the bytes it signs for the published rows are published here.
 */
export {
  fixtureVendor,
  foreignKey,
  mismatchedVendor,
  qeIdentity,
  secondsOf,
  servedAnswer,
  servedChain,
  servedChainOf,
  servedJsonBody,
  servedLevel,
  servedMemberText,
  servedSignatureMember,
  servedTcb,
  servedWrapperBody,
  signedDocument,
  tcbInfo,
  tcbInfoBody,
  testChain,
  testVendor,
  x5cOf,
  type ChainCertificate,
  type FixtureCurve,
  type ServedAnswer,
  type ServedComposition,
  type ServedLevel,
  type TestVendor,
} from './fixture-vendor.js';
