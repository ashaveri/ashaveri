export type SdkErrorCode =
  | 'NO_POLICY'
  | 'BAD_MANIFEST'
  | 'MANIFEST_KEY_NOT_PINNED'
  // A deployment manifest that arrives sealed, and the two ways a seal fails to say what a caller
  // needs it to say. The first is the absence of an authentication, the second the presence of one that
  // does not hold: a body altered after the deployment signed it, or a key that is not the one named in
  // the header. Neither is `BAD_MANIFEST`, which is a document that does not parse, and neither is
  // `MANIFEST_KEY_NOT_PINNED`, which is about the keys a manifest lists for signing receipts rather
  // than the key that signed the manifest itself.
  | 'MANIFEST_NOT_AUTHENTICATED'
  | 'MANIFEST_SIGNATURE_INVALID'
  // A receipt's own claim about which key epoch signed it, checked against what the deployment
  // publishes about its rotation. Two refusals where one would blur who disagreed: a manifest that
  // never named this epoch, and a manifest that named it and says this is not its key or not its
  // window. A third question, whether this client designated the key at all, stays
  // `MANIFEST_KEY_NOT_PINNED`'s alone.
  | 'MANIFEST_EPOCH_UNDECLARED'
  | 'MANIFEST_EPOCH_DISAGREES'
  // The two gaps between what a receipt claims about the model it was issued for and what the
  // authenticated deployment manifest declares it serves. The member each one weighs is `models[]`,
  // the array that pairs a served model id with the digest of the reading behind it, and the pair is
  // the shape of the epoch pair above: one is a manifest that does not speak of the model, the other
  // is a manifest that speaks of it and disagrees. They are two codes because the gaps are two and the
  // acts around them differ, the same reason `ANCHOR_MATERIAL_UNREACHED` and
  // `ANCHOR_MATERIAL_NOT_STANDING` are two: one is answered by the deployment declaring the model it
  // serves, the other by the two documents being brought around one reading. Neither is a pin code,
  // since `ISSUER_NOT_ALLOWED`, `INSTANCE_NOT_ALLOWED` and `MEASUREMENT_NOT_ALLOWED` weigh an
  // operator's allow-list against this document while these weigh this document's own declaration
  // against that one, and neither is a `MANIFEST_*` code, which weigh the seal and the epochs rather
  // than a row of what the sealed document says it serves. A run whose manifest was not authenticated
  // answers neither, because the `models[]` of a document nobody established is a claim and not a
  // declaration, and a check resting on it would be worth less than the gap it closed.
  | 'MODEL_UNDECLARED'
  | 'WEIGHTS_DISAGREE'
  | 'RECEIPT_NOT_FOUND'
  | 'REQUEST_HASH_MISMATCH'
  | 'RESPONSE_HASH_MISMATCH'
  | 'ISSUER_NOT_ALLOWED'
  | 'INSTANCE_NOT_ALLOWED'
  | 'MEASUREMENT_NOT_ALLOWED'
  // A stamp read from a source that cannot answer the demand a policy makes about it. One code covers
  // the three ways a source fails that demand, a wider uncertainty than the bound, a source nobody ever
  // measured, and a source declaring something that is not a count of seconds, because the policy asks
  // one question and none of the three answers it. What each refusal says, and why the unmeasured one is
  // not read as a bound of zero, is carried by the row this code has in `docs/error-codes.md` and by the
  // messages the raise site builds in `policy.ts`, which are the two copies a test can weigh, and it is
  // not argued out again here.
  // Not a pin code: nothing here was mismatched against a list of names, and a reader told an issuer is
  // unpinned looks in a different file from one told their clock is not bounded well enough
  | 'STAMP_SOURCE_TOO_UNCERTAIN'
  // A clock reading the caller handed this client that is not a count of milliseconds in the span the
  // format weighs its stamps in. Beside the code above rather than under it, and the pair goes one way:
  // that one weighs how far a deployment's source may stand from the instant it names, this one refuses
  // an argument that is not the instant its own parameter says it is. Neither is a verdict about a
  // receipt, and a caller told their clock is unbounded looks at the deployment while a caller told
  // their reading is the wrong scale looks at their own call.
  | 'CLIENT_CLOCK_OUT_OF_RANGE'
  // The key route's boot-scoped binding document, older than the age a policy demands of it. The
  // demand is maxKeyBindingAgeSeconds and the document is the attestation served beside the session
  // public key, constant for a whole boot and so replayable standing evidence unless a reader weighs
  // its age. Beside the clock code above rather than under it, and distinct from the evidence window
  // refusals, which weigh the per-request quote a receipt names rather than this boot-scoped one. The
  // epoch that carries the key is the ceiling the demand cannot exceed, so a binding read past its
  // epoch window lands here too, and a policy naming no bound never reaches this code at all.
  | 'KEY_BINDING_TOO_OLD'
  // A receipt whose anchor states that its material is not there, met by a policy that demanded an anchor
  // and reached beside the pins above, in the client's own verification rather than in the format reader.
  // One code for the two absences, because what a caller does with either is one act and the message names
  // which of the two it met.
  | 'ANCHOR_SLOT_NOT_HELD'
  // The two gaps a policy can find in the material an anchor's `held` slots digest, weighed where a reader hands a
  // receipt over with the readings it reached. They are two codes because the gaps are two and the acts around them
  // differ: an unreached digest is fixed by the container the reader holds, while reached material that does not stand
  // is fixed by the deployment's choice of collateral or by the reader's roots, and a reader told "the anchor failed"
  // about either would have to open the document to find out which one to go and get. A third state, a slot stating an
  // absence where the demand counts weighed material, is the code above rather than a new one, because the gap is the
  // presence the artifact stated.
  | 'ANCHOR_MATERIAL_UNREACHED'
  | 'ANCHOR_MATERIAL_NOT_STANDING'
  // A text member a deployment authored inside a receipt, holding something other than the shape the policy names for
  // it. Beside the pin codes above rather than under them: those compare one name against a list the operator pinned,
  // and this compares whatever a member states against a rule the auditor wrote. Not the writer's `BAD_PAYLOAD`, which
  // refuses to sign text that could forge a line, while this refuses signed text that is not the shape this reader
  // accepts. The value is named by its position and its length and never printed, because the class this runs over is
  // the class that forges the line a refusal is read off.
  | 'ATTESTED_TEXT_OUTSIDE_SHAPE'
  | 'GATEWAY_ERROR'
  // The admitted request reached an inference upstream that did not answer within one of the
  // gateway's connect, first-byte or idle bounds. The message names the bound that fired.
  | 'UPSTREAM_TIMEOUT'
  | 'NOT_RECEIPTED'
  // A streamed response that carried more than the bound this client was built with, stated as
  // `streamLimits`. Beside `NOT_RECEIPTED` rather than under `GATEWAY_ERROR`, because the caller's act
  // differs: an unreceipted response is a deployment that issued nothing to retry, and this is a response
  // that may be perfectly receipted and is still more than this caller agreed to read. One code covers
  // both bounds because the act around either is the same one, and the message names which bound fired,
  // the number it names and how much arrived.
  | 'STREAM_LIMIT_EXCEEDED'
  // A request this wrapper cannot put a receipt on before it goes out. `NOT_RECEIPTED` is the gateway's
  // answer about a response; this one is the client's answer about its own bytes, and the two are not one
  // code because the acts differ: that is a deployment that issued nothing, this is a request that was
  // never measurable here. It is reached only under `verify: 'strict'`, which is the one mode that promises
  // a verified answer for the request it sends, and `wrap.ts` states what the mode does with the same bytes
  // under the other two levels.
  | 'REQUEST_BODY_NOT_DIGESTIBLE'
  // A capture record. Both answer the question of what a reader was told to read and did not
  // get, and both sit beside NOT_RECEIPTED for that reason. Neither is it, because a capture
  // record is not a receipt, and the second is a contradiction between a claim and the bytes
  // beside it rather than a shape problem a re-encode could fix. A comment inside a declared
  // union carries no semicolon, because the document contract reads a union to its first one.
  | 'NOT_CAPTURE_RECORD'
  | 'CAPTURE_SIGNATURE_NOT_CARRIED'
  // An import envelope. Beside the two capture codes rather than under them, for the reason the
  // container codes of `@ashaveri/receipt` sit beside each other: the fixed sentence names the
  // document, and a caller reading a log line has to be told which record it was reading. The row
  // in `docs/error-codes.md` states its clauses one by one, from a member no version defines to a
  // derived representation that is not the bytes the transformation it names produces.
  | 'NOT_IMPORT_ENVELOPE'
  // A retention assessment, the public document that states whether a declared period was
  // continuously covered. The first is the layout's refusal, the second is the reading's: a
  // document whose stated outcome is not the outcome its own evidence supports is refused rather
  // than answered with a correction, because a claim and the evidence beside it that disagree
  // leave no other claim in the document priced. Neither is a verdict about a deployment, and
  // neither is a refusal of the retention manifest beside this family, which keeps its own code.
  | 'NOT_RETENTION_ASSESSMENT'
  | 'RETENTION_ASSESSMENT_DISAGREES'
  // Strict mode only: the hardware evidence behind a receipt. Listed in the order
  // the checks run, so the code identifies the stage that rejected the document.
  | 'EVIDENCE_NOT_FOUND'
  | 'EVIDENCE_NOT_HARDWARE'
  | 'EVIDENCE_NO_TRUST_ANCHORS'
  | 'EVIDENCE_DIGEST_MISMATCH'
  | 'EVIDENCE_VERIFICATION_FAILED'
  | 'EVIDENCE_NOT_VERIFIED'
  | 'EVIDENCE_REPORT_DATA_MISMATCH'
  | 'EVIDENCE_TEE_MISMATCH'
  | 'EVIDENCE_GPU_MISSING'
  | 'EVIDENCE_MEASUREMENT_MISMATCH'
  // A credential the client cannot use, refused before anything went on the wire.
  | 'AUTH_CONFIG'
  // A verification policy read out of a file. The format is a trust anchor, so every one of these
  // is a refusal to publish a digest over a document the loader is not certain it read correctly.
  | 'POLICY_FILE_INVALID'
  | 'POLICY_FILE_UNREADABLE'
  | 'POLICY_NOTHING_PINNED'
  | 'POLICY_EMPTY_PIN'
  | 'POLICY_ANCHOR_UNREADABLE'
  | 'POLICY_ANCHOR_DIGEST_MISMATCH';

export class SdkError extends Error {
  readonly code: SdkErrorCode;

  constructor(code: SdkErrorCode, message: string) {
    super(message);
    this.name = 'SdkError';
    this.code = code;
  }
}

export function sdkError(code: SdkErrorCode, message: string): never {
  throw new SdkError(code, message);
}
