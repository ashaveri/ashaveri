import { p384 } from '@noble/curves/nist.js';
import { sha384 } from '@noble/hashes/sha2.js';
import {
  checkCertificateValidity,
  decodeBase64,
  derEcdsaSignature,
  parseCertificateChain,
  verifyCertificateSignature,
  type ParsedCertificate,
} from './der.js';
import { equalBytes, toHex } from './events.js';
import { fail } from './errors.js';

/**
 * Verification of the evidence an NVIDIA confidential-computing GPU signs about
 * itself, offline and against a pinned vendor root.
 *
 * The report is a DMTF SPDM GET_MEASUREMENTS exchange rather than a self-contained
 * signed document: the host's request is prepended to the GPU's response, and the
 * signature covers both. Nothing here reaches out to NVIDIA's attestation service,
 * the same posture the TDX and SNP legs keep, so certificate revocation and the
 * golden driver and VBIOS measurements are out of scope.
 *
 * That limit is not only a preference. NVIDIA's RIM service and NRAS each sit behind an
 * NVIDIA attestation account, so a golden measurement or an NRAS verdict is an external
 * dependency to be agreed with NVIDIA rather than a call this package could simply make.
 *
 * Nor do the certificates hide the revocation question. Of the five in
 * `test/fixtures/nvidia-hopper-cert-chain.pem`, NVIDIA GH100 Identity and NVIDIA GH100
 * Provisioner ICA 1 each carry an OCSP pointer and a CRL distribution point, and the
 * device leaf, its BROM certificate and the pinned root carry neither. Nothing above is
 * consulted here.
 */

/**
 * The request is 4 header bytes, a 32-byte nonce and one slot-id byte, and carries
 * no length field of its own, so the response boundary is fixed by that layout.
 */
const REQUEST_BYTES = 37;
/** ECDSA P-384 as the GPU writes it: raw r and s concatenated, no DER wrapper. */
const SIGNATURE_BYTES = 96;
const NONCE_BYTES = 32;
const SPDM_1_1 = 0x11;
const MEASUREMENTS_RESPONSE = 0x60;

export interface NvidiaEvidence {
  /** The captured report: SPDM request bytes followed by the signed response. */
  readonly report: Uint8Array;
  /** PEM or concatenated-DER certificates, leaf first, ending at a pinned root. */
  readonly certChain: Uint8Array;
}

export interface NvidiaVerification {
  readonly signatureVerified: true;
  /** The challenge the GPU was asked to sign, read from inside the signed region. */
  readonly nonce: Uint8Array;
}

/**
 * The per-device reports inside the JSON array `nvattest --collect` writes.
 *
 * This is the vendor's own container rather than one this project builds: `evidence` is the SPDM
 * request followed by the signed response and `certificate` the chain beside it, both
 * base64, so the bytes a gateway serves are the bytes the device produced and a client
 * can take them to NVIDIA's tool. Reading them is not a verdict on anything, and an
 * empty array is a well-formed bundle that names no device; whether that is acceptable
 * depends on the claim being made, which is the caller's question.
 */
export function parseNvidiaEvidenceBundle(document: Uint8Array): NvidiaEvidence[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(document));
  } catch {
    return fail('MALFORMED_GPU_BUNDLE', 'the document is not JSON');
  }
  if (!Array.isArray(parsed)) {
    return fail('MALFORMED_GPU_BUNDLE', 'the document is not the JSON array the format promises');
  }
  return parsed.map((entry, index) => {
    const fields = entry !== null && typeof entry === 'object' ? (entry as Record<string, unknown>) : null;
    return {
      report: bundleField(fields, index, 'evidence'),
      certChain: bundleField(fields, index, 'certificate'),
    };
  });
}

/** One device's base64 payload, or the reason this bundle cannot be read at all. */
function bundleField(fields: Record<string, unknown> | null, index: number, name: string): Uint8Array {
  const value = fields?.[name];
  if (typeof value !== 'string') {
    return fail('MALFORMED_GPU_BUNDLE', `device ${index} carries no ${name} string`);
  }
  try {
    return decodeBase64(value);
  } catch (error) {
    return fail('MALFORMED_GPU_BUNDLE', `device ${index} ${name}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

export interface NvidiaOptions {
  /** Verification time in milliseconds since the Unix epoch, used for certificate validity. */
  readonly nowMillis?: number;
  /** DER or PEM trust anchors. Verification fails closed when none are supplied. */
  readonly trustedRoots?: readonly Uint8Array[];
  /**
   * The challenge this report had to answer. Comparing it against the nonce the
   * GPU signed is what makes the evidence fresh: a captured report answers a
   * different challenge and is refused.
   */
  readonly expectedNonce?: Uint8Array;
}

interface SpdmMeasurements {
  readonly signed: Uint8Array;
  readonly nonce: Uint8Array;
  readonly signature: Uint8Array;
}

function readUintLE(value: Uint8Array, offset: number, bytes: number): number {
  let out = 0;
  for (let i = 0; i < bytes; i++) out += (value[offset + i] ?? 0) * 2 ** (8 * i);
  return out;
}

function toBigUint(bytes: Uint8Array): bigint {
  let out = 0n;
  for (const byte of bytes) out = (out << 8n) | BigInt(byte);
  return out;
}

/** Splits a report into the signed span, the nonce and the raw signature. */
function parseSpdmMeasurements(report: Uint8Array): SpdmMeasurements {
  const response = report.subarray(REQUEST_BYTES);
  if (report.length < REQUEST_BYTES + 10 + SIGNATURE_BYTES) {
    fail('MALFORMED_REPORT', `GPU report is ${report.length} bytes, too short to hold a request and a signed response`);
  }
  if (report[0] !== SPDM_1_1) {
    fail('UNSUPPORTED_QUOTE', `GPU report request declares SPDM version 0x${(report[0] ?? 0).toString(16)}, only 1.1 (0x11)`);
  }
  if (response[0] !== SPDM_1_1) {
    fail('UNSUPPORTED_QUOTE', `GPU report response declares SPDM version 0x${(response[0] ?? 0).toString(16)}, only 1.1 (0x11)`);
  }
  if (response[1] !== MEASUREMENTS_RESPONSE) {
    fail('MALFORMED_REPORT', `GPU report holds response code 0x${(response[1] ?? 0).toString(16)}, not a measurements response (0x60)`);
  }
  const recordLength = readUintLE(response, 5, 3);
  const nonceOffset = 8 + recordLength;
  if (response.length < nonceOffset + NONCE_BYTES + 2) {
    fail('MALFORMED_REPORT', `measurement record is declared as ${recordLength} bytes, leaving no room for the nonce`);
  }
  const opaqueLength = readUintLE(response, nonceOffset + NONCE_BYTES, 2);
  const signatureOffset = nonceOffset + NONCE_BYTES + 2 + opaqueLength;
  if (response.length !== signatureOffset + SIGNATURE_BYTES) {
    fail('TRAILING_BYTES', `GPU report leaves ${response.length - signatureOffset} bytes after the measurement fields, expected a ${SIGNATURE_BYTES}-byte signature`);
  }
  return {
    signed: report.subarray(0, report.length - SIGNATURE_BYTES),
    nonce: response.slice(nonceOffset, nonceOffset + NONCE_BYTES),
    signature: response.subarray(signatureOffset),
  };
}

/** Walks from the leaf until an entry a pinned root signs, checking every link. */
function verifyDeviceChain(chain: readonly ParsedCertificate[], roots: readonly ParsedCertificate[], nowMillis: number): ParsedCertificate {
  let anchor = -1;
  for (let i = chain.length - 1; i >= 0; i--) {
    if (roots.some((root) => equalBytes(root.subject, (chain[i] as ParsedCertificate).subject))) {
      anchor = i;
      break;
    }
  }
  if (anchor < 0) {
    fail('MISSING_TRUST_ROOT', 'GPU certificate chain does not lead to any pinned NVIDIA root certificate');
  }
  if (anchor === 0) {
    fail('CERT_CHAIN_INVALID', 'GPU certificate chain begins at the trust anchor, so no device key is attested');
  }
  for (let i = 0; i < anchor; i++) {
    const cert = chain[i] as ParsedCertificate;
    const issuer = chain[i + 1] as ParsedCertificate;
    const name = `GPU chain entry ${i}`;
    if (!equalBytes(cert.issuer, issuer.subject)) {
      fail('CERT_CHAIN_INVALID', `${name} was not issued by entry ${i + 1}`);
    }
    checkCertificateValidity(cert, nowMillis, name);
    verifyCertificateSignature(issuer, cert, name);
  }
  checkCertificateValidity(chain[anchor] as ParsedCertificate, nowMillis, `GPU chain entry ${anchor}`);
  return chain[0] as ParsedCertificate;
}

/**
 * Which challenge a device report answers, read from inside the signed region.
 *
 * No signature check and no trust roots: this says nothing about whether the
 * report is genuine, only about which request it claims to reply to. A producer
 * needs exactly that much to refuse serving evidence collected for someone
 * else's challenge; the verdict stays with `verifyNvidiaRats`.
 */
export function readNvidiaChallenge(report: Uint8Array): Uint8Array {
  return parseSpdmMeasurements(report).nonce;
}

export function verifyNvidiaRats(evidence: NvidiaEvidence, options: NvidiaOptions): NvidiaVerification {
  const nowMillis = options.nowMillis ?? Date.now();
  const expectedNonce = options.expectedNonce;
  const rawRoots = options.trustedRoots ?? [];
  if (rawRoots.length === 0) {
    fail('MISSING_TRUST_ROOT', 'GPU evidence verification needs at least one pinned NVIDIA root certificate');
  }
  const { signed, nonce, signature } = parseSpdmMeasurements(evidence.report);
  if (expectedNonce !== undefined && !equalBytes(expectedNonce, nonce)) {
    fail('CHALLENGE_MISMATCH', `the GPU signed a report for challenge ${toHex(nonce)}, this request expected ${toHex(expectedNonce)}`);
  }
  const chain = parseCertificateChain(evidence.certChain);
  if (chain.length === 0) {
    fail('MALFORMED_CERTIFICATE', 'GPU certificate chain holds no certificates');
  }
  const roots = rawRoots.flatMap((blob) => parseCertificateChain(blob));
  const leaf = verifyDeviceChain(chain, roots, nowMillis);
  if (leaf.publicKey.kind !== 'ec-p384') {
    fail('UNSUPPORTED_CERT_ALGORITHM', `GPU leaf certificate carries a ${leaf.publicKey.kind} key, not the ec-p384 key the report signature is made with`);
  }
  const der = derEcdsaSignature(
    toBigUint(signature.subarray(0, 48)),
    toBigUint(signature.subarray(48, SIGNATURE_BYTES)),
    p384.Point.CURVE().n,
  );
  if (!p384.verify(der, sha384(signed), leaf.publicKey.point, { format: 'der' })) {
    fail('BAD_SIGNATURE', 'GPU report signature does not verify under its own leaf certificate');
  }
  return { signatureVerified: true, nonce };
}
