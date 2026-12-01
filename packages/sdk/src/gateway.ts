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
import { chainEntries, type ChainedEntry, type DeploymentManifest } from './manifest.js';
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
 * ordering rule that refuses an older document and a chain rule that refuses a document whose history does not
 * extend the one held, resolves the receipt signing key (pinned through the policy when one is set), and fetches
 * receipts and attestation documents with a short retry window for gateways that publish them just after the
 * response body finishes.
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
   * Read the manifest route again, and adopt the answer only if it is not older than the one held and its
   * history extends it.
   *
   * Two refusals, in this order, and each answers a different way a served document can be stale.
   *
   * The ordering rule: a served manifest whose `epk` is below the `epk` of a read that succeeded here is refused,
   * because a gateway publishes the epoch it was started with and never lowers it, so such a document is a stale
   * answer at that route rather than a rotation, and adopting it would retire keys and epoch windows this client
   * has already been given.
   *
   * The chain rule, `requireExtendingChain` below: a served manifest at or above the epoch held is still refused
   * when it drops, or re-declares under another key, an epoch this client has adopted. The ordering rule cannot
   * reach that case, because the served epoch is the higher one and the document's own chain is perfect; what it
   * fails to do is continue the history the client holds, which is the one thing a chain is for.
   *
   * Two things the rules do not claim, both of them limits of the document rather than of this method. The
   * served epoch is read by the same reader a first read uses, so a seal is authenticated before either is
   * weighed, and a document this policy cannot attribute never reaches a comparison. And no member orders two
   * manifests inside one epoch, so a served document at the epoch held that carries the held history forward is
   * adopted: the deployment stamps both under that epoch, and the client cannot be told which of the two the
   * deployment wrote first.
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
    if (held !== undefined) requireExtendingChain(held, read.manifest);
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

/**
 * Refuse a served manifest whose rotation history does not extend the one this session holds.
 *
 * The rule, stated where it runs: every epoch-shaped entry the client has adopted has to appear in the served
 * document at the same position of its chain, carrying the same `kid`, `publicKey`, `epk`, `validFrom` and
 * `prev`. The served chain may add entries above those; it may not drop one, move one, or re-declare one under
 * another key. A refusal names the epochs that stopped being declared and uses `MANIFEST_EPOCH_DISAGREES`,
 * because two statements of one rotation that disagree is what that code already means, and the document that
 * disagrees with the client's own history is the older statement of it whatever its `epk` claims.
 *
 * Why the ordering rule above is not enough: it reads one number, and a deployment that starts a fresh volume
 * raises that number while its journal remembers nothing of the epochs before it. Such a document is internally
 * perfect, because `parseManifest` re-digests each row against the rows above the *document's own* first row, so
 * every entry chains and the first states the digest of no entries. Nothing about the bytes says whether the
 * history in front of the reader is the whole history or the tail of one, and the only thing a reader holds that
 * could say so is the history it was given before. That is what this compares, which is why the rule belongs to
 * a session rather than to a document, and why a session that has adopted nothing enforces nothing here: a fresh
 * volume's one-entry history has to stay adoptable by a fresh client, or a deployment could not be started.
 *
 * `prev` is in the comparison because the rule states it, and what that buys is worth saying exactly. Both
 * documents reached here through `parseManifest`, which forces each one's chain to reproduce from the digest of
 * no entries, so wherever a held row and a served row carry the same four members at the same position their
 * digests agree as well: a position where `prev` alone differs is a sha256 collision, and no caller can build
 * one through a published entry point. The member is compared rather than assumed because the only thing that
 * makes that argument close is the check in the other file, and a rule leaning on a check it did not run says
 * so. The same is why this function needs no defence against a held history that does not chain: a document
 * failing its own chain never became the cached one, because `parseManifest` is the only route into the cache.
 *
 * One limit, and it is the format's rather than this function's. Section 4.7 of `docs/receipt-spec.md` states
 * that a retired seed re-namespaces every receipt id at once, so an epoch a deployment retires leaves its served
 * history because a new volume's journal never recorded it, while the client refuses that disappearance because
 * it still holds receipts signed inside the window: the deployment drops a retired epoch for a reason it can
 * state and the client refuses it for a reason it can, and from the document alone a reader can tell neither,
 * because the chain says only that the rows in hand agree with each other. A client with a history is therefore
 * safe in both readings and a client without one is silent in both, which is the whole of what a reader can do
 * with a document that does not mention what it left out.
 */
function requireExtendingChain(held: DeploymentManifest, served: DeploymentManifest): void {
  const heldChain = chainEntries(held);
  const servedChain = chainEntries(served);
  const lost: number[] = [];
  let gap: { readonly position: number; readonly epoch: number; readonly phrase: string } | undefined;
  for (const [position, entry] of heldChain.entries()) {
    const counterpart = servedChain[position];
    if (counterpart !== undefined && sameChainEntry(entry, counterpart)) continue;
    lost.push(entry.epk);
    gap ??= { position, epoch: entry.epk, phrase: gapPhrase(entry, counterpart) };
  }
  if (gap === undefined) return;
  throw new SdkError(
    'MANIFEST_EPOCH_DISAGREES',
    `the deployment manifest served now chains ${String(servedChain.length)} ${servedChain.length === 1 ? 'entry' : 'entries'} and does not extend the ${String(heldChain.length)}-entry history this session holds: position ${String(gap.position)} of that history is epoch ${gap.epoch} and the served chain ${gap.phrase} there, so adopting it would stop declaring ${nameEpochs(lost)}, and a receipt signed inside the window of any epoch it names would read as one from an epoch this deployment never had`,
  );
}

/** Whether one served row carries a held row forward: all five members, or the entry is a different one. */
function sameChainEntry(held: ChainedEntry, served: ChainedEntry): boolean {
  return (
    held.kid === served.kid &&
    held.publicKey === served.publicKey &&
    held.epk === served.epk &&
    held.validFrom === served.validFrom &&
    held.prev === served.prev
  );
}

/** How the served chain fails one held entry, in the shortest sentence that says which of the three it is. */
function gapPhrase(held: ChainedEntry, served: ChainedEntry | undefined): string {
  if (served === undefined) return 'names nothing';
  if (served.epk !== held.epk) return `names epoch ${served.epk}`;
  return 'names another key or start';
}

/** The epochs a refusal is about, named as one clause: `epoch 1`, or `epochs 1 and 2`. */
function nameEpochs(epochs: readonly number[]): string {
  const words = epochs.map((epoch) => String(epoch)).join(', ');
  const at = words.lastIndexOf(', ');
  const named = at < 0 ? words : `${words.slice(0, at)} and ${words.slice(at + 2)}`;
  return epochs.length === 1 ? `epoch ${named}` : `epochs ${named}`;
}
