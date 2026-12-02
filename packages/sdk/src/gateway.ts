import { claimsConfidentialDevice, decodeReceipt, type ReceiptVersion, type VerifiedReceipt } from '@ashaveri/receipt';
import { fromBase64Url, toHex } from './b64.js';
import {
  deviceReports,
  evidenceReportData,
  requireHardwareEvidence,
  verifyCompletionEvidence,
  type EvidenceTrustAnchors,
  type VerifiedEvidence,
} from './evidence.js';
import { SdkError, type SdkErrorCode } from './errors.js';
import { adjudicateReceiptEpoch, type EpochVerdict, type ReceiptEpochClaim } from './epoch.js';
import { readDeploymentManifest, type ManifestAuthentication, type ReadManifestResult } from './manifest-auth.js';
import type { DeploymentManifest } from './manifest.js';
import type { AnchorSlotReading, AshaveriPolicy } from './policy.js';
import { verifyCompletionReceipt } from './verify.js';

const GATEWAY_FETCH_ATTEMPTS = 3;

export interface GatewaySessionOptions {
  readonly fetchImpl?: typeof fetch;
  readonly policy?: AshaveriPolicy;
}

export interface VerifyReceiptedParams {
  readonly receiptBytes: Uint8Array;
  readonly nonce: Uint8Array;
  readonly requestHash: Uint8Array;
  readonly responseHash: Uint8Array;
  /**
   * The response bytes themselves, from which the region a payload naming a marking attests is read.
   * Required, because an optional member is a route by which a live verification skips the mark
   * without saying so: see `VerifyCompletionParams.responseBytes`.
   */
  readonly responseBytes: Uint8Array;
  /** Wall clock in milliseconds since the epoch; defaults to Date.now. */
  readonly nowMillis?: number;
  /**
   * What the reader established about the material this receipt's `held` anchor slots digest, one reading per slot
   * it reached anything about, in the shapes `AnchorSlotReading` states.
   *
   * Forwarded untouched to `verifyCompletionReceipt`, which is the one place a policy demanding weighed slots is
   * answered, and never read here: a session that is handed none is handed the same verdict it always gave, and so
   * is a session whose policy names no demand. The client path is where the demand lives, and a command line that
   * runs this client is the one place the material can arrive from a file.
   */
  readonly anchorReadings?: readonly AnchorSlotReading[];
  /**
   * Which receipt payload versions this call reads, forwarded to the pre-read decode and to the client verify,
   * which both read the one set. Absent means every version the package parses.
   */
  readonly acceptedVersions?: readonly ReceiptVersion[];
}

export interface VerifyCompletionOptions extends VerifyReceiptedParams {
  /**
   * Also fetch and verify the platform evidence the receipt points at. This is
   * the step `strict` mode adds on top of receipt verification.
   */
  readonly verifyEvidence?: boolean;
  /** Vendor roots to chain to, overriding the policy's. */
  readonly anchors?: EvidenceTrustAnchors;
}

export interface VerifiedCompletion {
  readonly receipt: VerifiedReceipt;
  /** The verified evidence, or null when `verifyEvidence` was not requested. */
  readonly attestation: VerifiedEvidence | null;
}

/**
 * Tracks one gateway endpoint: caches its deployment manifest, which `refreshManifest` re-reads under an
 * ordering rule that refuses an older document, resolves the
 * receipt signing key (pinned through the policy when one is set), and fetches
 * receipts and attestation documents with a short retry window for gateways
 * that publish them just after the response body finishes.
 */
export class GatewaySession {
  readonly baseUrl: string;
  private readonly options: GatewaySessionOptions;
  private manifestPromise: Promise<ReadManifestResult> | undefined;

  constructor(baseUrl: string, options: GatewaySessionOptions = {}) {
    this.baseUrl = baseUrl;
    this.options = options;
  }

  private get fetchImpl(): typeof fetch {
    return this.options.fetchImpl ?? globalThis.fetch;
  }

  /**
   * The deployment manifest, fetched once and cached: a read that failed is not an answer about the
   * deployment, so the next call fetches again.
   *
   * The bytes arrive in either of two shapes and both are read here: a sealed document is verified
   * before its contents are handed over, and a document this client cannot authenticate is handed
   * over anyway with its status stated, because the pins a manifest carries are ones a verifier checks
   * receipts against rather than facts it has to accept. What never happens is a seal that fails to
   * hold being read as a plain document: a body altered after it was signed is refused, not downgraded.
   */
  manifest(): Promise<DeploymentManifest> {
    return this.readManifest().then((read) => read.manifest);
  }

  /**
   * What this session concluded about the manifest it fetched, which is the advisory a caller reports
   * beside a verdict: whether a seal was served, whether it authenticated, and the sentence naming the
   * reason when it did not. It never throws for an absent seal, because "the deployment publishes no
   * signature and you designated no signing key" is a state of the world rather than a failure, and it
   * is the state a real deployment can be in.
   */
  manifestAuthentication(): Promise<ManifestAuthentication> {
    return this.readManifest().then((read) => read.authentication);
  }

  /**
   * Read the manifest route again, and adopt the answer only if it cannot be older than the one held.
   *
   * The rule, stated where it runs: a served manifest whose `epk` is below the `epk` of a read that
   * succeeded here is refused, because a gateway publishes the epoch it was started with and never lowers
   * it, so such a document is a stale answer at that route rather than a rotation, and adopting it would
   * retire keys and epoch windows this client has already been given.
   *
   * Two things the rule does not claim, both of them limits of the document rather than of this method. The
   * served epoch is read by the same reader a first read uses, so a seal is authenticated before any
   * ordering is weighed, and a document this policy cannot attribute never reaches the comparison. And no
   * member orders two manifests inside one epoch, so a served document at the epoch held is adopted: the
   * deployment stamps both under that epoch, and the client cannot be told which the deployment wrote first.
   */
  async refreshManifest(): Promise<DeploymentManifest> {
    const held = await this.heldManifest();
    const read = await this.fetchManifest();
    if (held !== undefined && read.manifest.epk < held.epk) {
      throw new SdkError(
        'MANIFEST_EPOCH_DISAGREES',
        `the deployment manifest served now declares epoch ${read.manifest.epk}, below the epoch ${held.epk} this session already holds, so adopting it would move the deployment's stated rotation backwards`,
      );
    }
    const installed = await this.installManifestRead(Promise.resolve(read));
    return installed.manifest;
  }

  /** The manifest held by a read that answered, which is the floor a refresh is measured against. */
  private heldManifest(): Promise<DeploymentManifest | undefined> {
    const cached = this.manifestPromise;
    return cached === undefined
      ? Promise.resolve(undefined)
      : cached.then((read) => read.manifest, () => undefined);
  }

  private readManifest(): Promise<ReadManifestResult> {
    return this.manifestPromise ?? this.installManifestRead(this.fetchManifest());
  }

  /**
   * Put one read in front of the session and take it back out if it fails.
   *
   * A read that rejected states nothing about the deployment, so keeping it would turn one dropped socket
   * into a permanent verdict for a client that lives for days; a read that resolved is the deployment's own
   * statement and is kept, because a manifest is not a per-request nonce. The identity test is what lets a
   * refresh install a newer read while an older attempt is still in flight: the stale attempt's failure
   * must not undo the read that replaced it.
   */
  private installManifestRead(read: Promise<ReadManifestResult>): Promise<ReadManifestResult> {
    const guarded = read.catch((err: unknown) => {
      if (this.manifestPromise === guarded) this.manifestPromise = undefined;
      throw err;
    });
    this.manifestPromise = guarded;
    return guarded;
  }

  /** One fetch of the manifest route, authenticated by the reader that states what a seal is worth. */
  private async fetchManifest(): Promise<ReadManifestResult> {
    let response: Response;
    try {
      response = await this.fetchImpl(`${this.baseUrl}/deployment-manifest`);
    } catch (err) {
      throw new SdkError('GATEWAY_ERROR', `cannot fetch deployment manifest: ${(err as Error).message}`);
    }
    if (!response.ok) {
      throw new SdkError('GATEWAY_ERROR', `deployment manifest request failed with status ${response.status}`);
    }
    return readDeploymentManifest(new Uint8Array(await response.arrayBuffer()), this.options.policy);
  }

  async receiptBytes(id: string): Promise<Uint8Array> {
    return this.fetchBytes(
      `${this.baseUrl}/receipts/${encodeURIComponent(id)}`,
      'receipt',
      'RECEIPT_NOT_FOUND',
      `for id ${id}`,
    );
  }

  /**
   * The attestation document bound to a report data value, as published on the
   * gateway's evidence endpoint.
   */
  async attestationBytes(reportData: Uint8Array): Promise<Uint8Array> {
    return this.fetchBytes(
      `${this.baseUrl}/attestation?report_data=${toHex(reportData)}`,
      'evidence',
      'EVIDENCE_NOT_FOUND',
      `for report data ${toHex(reportData)}`,
    );
  }

  /**
   * Device evidence for the same report data, from the route beside the platform one.
   *
   * Only a composite receipt sends a client here. These bytes are the vendor's own
   * array rather than a document the receipt commits to, so nothing anchors them but
   * the signature: what makes them this request's evidence is a genuine device having
   * signed this challenge, which is also why the URL is derived rather than read from
   * the receipt.
   */
  async deviceAttestationBytes(reportData: Uint8Array): Promise<Uint8Array> {
    return this.fetchBytes(
      `${this.baseUrl}/attestation/gpu?report_data=${toHex(reportData)}`,
      'device evidence',
      'EVIDENCE_NOT_FOUND',
      `for report data ${toHex(reportData)}`,
    );
  }

  async verifyReceipted(params: VerifyReceiptedParams): Promise<VerifiedReceipt> {
    const decoded = decodeReceipt(params.receiptBytes, { acceptedVersions: params.acceptedVersions });
    const verifyKey = await this.resolveKey(decoded.header.kid, {
      kid: toHex(decoded.header.kid),
      epoch: decoded.payload.epk,
      issuedAt: decoded.payload.iat,
    });
    return verifyCompletionReceipt({
      receiptBytes: params.receiptBytes,
      nonce: params.nonce,
      requestHash: params.requestHash,
      responseHash: params.responseHash,
      responseBytes: params.responseBytes,
      verifyKey,
      policy: this.options.policy,
      nowMillis: params.nowMillis,
      anchorReadings: params.anchorReadings,
      acceptedVersions: params.acceptedVersions,
    });
  }

  /**
   * Verifies a completion: the receipt always, and in strict mode the platform
   * evidence the receipt commits to through `att.d`.
   *
   * The receipt comes first because it is the cheaper check and the reason the
   * evidence is worth fetching at all: its `tee` label alone can settle strict
   * mode, so a deployment claiming no hardware is rejected without a round trip.
   * The expected report data is recomputed from the client's own nonce, the client's
   * own request bytes, and the session key the decoded receipt names in its own `enc`
   * arm, never from an argument beside the receipt, rather than read from the
   * gateway, so the gateway cannot point the client at a quote for other work, and a
   * reader holding one document can reach the same value this line reaches.
   *
   * A composite claim costs a second document. `att.d` covers only the platform
   * quote, so the device report arrives beside it and is believed on the strength
   * of its own signature over the same challenge; both legs are handed to
   * `verifyCompletionEvidence` together rather than judged apart, because the
   * claim is one sentence about one request.
   */
  async verifyCompletion(params: VerifyCompletionOptions): Promise<VerifiedCompletion> {
    const receipt = await this.verifyReceipted(params);
    if (params.verifyEvidence !== true) {
      return { receipt, attestation: null };
    }
    const tee = receipt.payload.meas.tee;
    requireHardwareEvidence(tee);
    const expectedReportData = evidenceReportData(
      params.nonce,
      params.requestHash,
      receipt.payload.v === 2 ? receipt.payload.enc : undefined,
    );
    const document = await this.attestationBytes(expectedReportData);
    const gpuEvidence = claimsConfidentialDevice(tee)
      ? deviceReports(await this.deviceAttestationBytes(expectedReportData))
      : undefined;
    return {
      receipt,
      attestation: verifyCompletionEvidence({
        document,
        expectedReportData,
        gpuEvidence,
        payload: receipt.payload,
        anchors: params.anchors ?? this.options.policy?.trustAnchors,
        nowMillis: params.nowMillis,
      }),
    };
  }

  private async fetchBytes(
    url: string,
    what: string,
    notFound: SdkErrorCode,
    detail: string,
  ): Promise<Uint8Array> {
    for (let attempt = 1; attempt <= GATEWAY_FETCH_ATTEMPTS; attempt++) {
      let response: Response;
      try {
        response = await this.fetchImpl(url);
      } catch (err) {
        throw new SdkError('GATEWAY_ERROR', `cannot fetch ${what}: ${(err as Error).message}`);
      }
      if (response.ok) return new Uint8Array(await response.arrayBuffer());
      // Only a missing artifact is worth retrying: a receipt or quote the
      // gateway wrote a moment ago can briefly 404 while it is still landing.
      if (response.status !== 404) {
        throw new SdkError('GATEWAY_ERROR', `${what} request failed with status ${response.status}`);
      }
      if (attempt < GATEWAY_FETCH_ATTEMPTS) await delay(25 * attempt);
    }
    throw new SdkError(notFound, `no ${what} available ${detail}`);
  }

  /**
   * Adjudicate a receipt's claim about its own signing epoch against the deployment manifest.
   *
   * Public because the rule has exactly one copy and two callers: the line below that refuses a
   * receipt on it, and the offline reporter that prints the verdict it reached. A second statement of
   * what a superseded epoch means would be the same drift risk in two places that the client's answer
   * and an auditor's answer were written to remove.
   */
  async adjudicateEpoch(claim: ReceiptEpochClaim): Promise<EpochVerdict> {
    return adjudicateReceiptEpoch(await this.manifest(), claim);
  }

  private async resolveKey(kid: Uint8Array, claim: ReceiptEpochClaim): Promise<Uint8Array> {
    const keyBytes = await this.resolveSigningKey(kid);
    const verdict = await this.adjudicateEpoch(claim);
    if (!verdict.ok) {
      throw new SdkError(
        verdict.code,
        `receipt key ${claim.kid} claims epoch ${claim.epoch} signed at ${claim.issuedAt}, and the deployment manifest does not support that: ${verdict.detail}`,
      );
    }
    return keyBytes;
  }

  private async resolveSigningKey(kid: Uint8Array): Promise<Uint8Array> {
    const kidHex = toHex(kid);
    const manifest = await this.manifest();
    const declared = manifest.keys.find((entry) => entry.kid === kidHex);
    const policy = this.options.policy;
    if (policy === undefined) {
      if (declared === undefined) {
        throw new SdkError('BAD_MANIFEST', `receipt key ${kidHex} is not declared by the deployment manifest`);
      }
      return fromBase64Url(declared.publicKey);
    }
    const pinned = policy.keys?.[kidHex];
    if (pinned === undefined) {
      throw new SdkError('MANIFEST_KEY_NOT_PINNED', `receipt key ${kidHex} is not pinned by the policy`);
    }
    if (declared === undefined || declared.publicKey !== pinned) {
      throw new SdkError('MANIFEST_KEY_NOT_PINNED', `deployment manifest key ${kidHex} does not match the pinned key`);
    }
    return fromBase64Url(pinned);
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}
