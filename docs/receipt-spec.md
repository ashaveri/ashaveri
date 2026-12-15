# Ashaveri Receipt Specification

Status: Draft, payload versions 1 and 2. The binary format is normatively defined by
[`packages/receipt/receipt.cddl`](../packages/receipt/receipt.cddl) and the golden conformance
vectors in `@ashaveri/fixtures`. Which suites and fixtures are published, and which payload version
each of the receipt fixtures carries, is stated once in the inventory in
[vectors.md](vectors.md) rather than restated file by file here. This document specifies the format
together with the HTTP protocol used to deliver receipts, and the algorithm clients follow to
verify them. Section 6 says which payload versions a verifier reads, and section 7 states what a published
release promises about the formats its readers parse.

## 1. Overview

An Ashaveri receipt is a detached, signed statement from a gateway about one inference
response. It binds, under a single Ed25519 signature:

- the exact request bytes the client sent,
- the exact response bytes the client received,
- the model id and a weights digest,
- the TEE measurement the deployment claims,
- the token metering for the call,
- a client-supplied nonce and an issuance time.

A client that holds the gateway's public key can verify, offline, that the bytes it saw are
the bytes the gateway vouches for, and can pin which keys, deployments, and measurements it
is willing to accept.

**Four documents are called a manifest, and the word means none of them on its own.** The
*deployment manifest* (`packages/receipt/manifest.cddl`, one version) states which keys sign a
deployment's receipts and is fetched over HTTP. The *pack manifest* (`packages/receipt/pack.cddl`,
one version) is the signed body inside an evidence pack and states a span, a chain and a duty; its
own specification is [pack-v1.md](pack-v1.md). The *retention manifest* (section 5.3 and section 5.4,
two versions) is an unsigned JSON file a deployment writes about its own store. A *redaction
manifest* is the excision amendment over a pack, and its rows are in [error-codes.md](error-codes.md).
Each section below uses the bare word for the document that section is about, and a reference that
crosses between them is qualified. The four share nothing but the name: their `v` members are
independent numbers, their signed content types differ, and a reader that guessed which one a bare
"manifest" meant would be weighing a document it was never handed.

## 2. Envelope

A receipt is a COSE_Sign1 object (RFC 9052 section 4.2) encoded with deterministic CBOR
(RFC 8949 Core Deterministic Encoding, section 4.2.1) and tagged with CBOR tag 18:

```text
COSE_Sign1([
    protected:   bstr  ; CBOR-encoded Ashaveri-Protected-Header
    unprotected: { * any => any }
    payload:     bstr  ; CBOR-encoded Ashaveri-Receipt-Payload
    signature:   bstr  ; 64 bytes, Ed25519 over the Sig_structure
])
```

The protected header contains exactly three parameters:

| Label | Name | Value |
|---|---|---|
| 1 | alg | -8 (EdDSA, Ed25519 per RFC 8032) |
| 3 | typ | "ashaveri/receipt" |
| 4 | kid | 32-byte key id, sha256 of the Ed25519 public key |

The list is exhaustive, not illustrative. Those bytes are hashed into the `Sig_structure`, so a label
the table does not name is a parameter the issuer authenticated, and a verifier that read the three
it knows and returned those would hand its caller a document other than the one that was signed. A
receipt whose protected header carries any other label is refused, and the refusal names the label. The
rule closes by number rather than by names this document recognizes, so it reaches the parameters RFC
9052 registers as well: `crit`, label 2, a sender's way of asking that a recipient understand something
about the message, is refused in the signed header like any label the table does not name. Nothing here
answers such an ask, and not because the number is unknown to it: a sender may still write a label 2
into the unprotected map, which the format leaves open on purpose, and that map carries no claim about
the response, as the paragraph below says of it.

The list is exhaustive about names, and it is exhaustive about types. The three labels are integers and
the value at each is the kind the table gives it, so the header is decoded where no floating-point
number may appear, in a key as much as in a value. A label written as the half-float `1.0` arrives in
the same slot of the map a reader is handed as the integer `1`, and the value it carries is the one
that stands for both, because core deterministic ordering writes the one-byte integer first and the
three-byte float last and the later key is the one a reader of the finished map sees. Refusing that
document is the header's closure rule applied where it still means something rather than a type check
run late: once the bytes have become a map there is nothing left to distinguish, and two verifiers can
read one signed header and name different parameters in it. The same reaches `alg`, whose value is the
integer `-8`; a `-8` written as a float is refused with the header, while an `alg` holding a suite this
format does not sign with keeps its own answer. The map outside the signature is not read this way: the
format writes `{ * any => any }` for it, and a number in a place the format declines to describe is
not an integer wearing another coat.

The signature is computed over the RFC 9052 Sig_structure (section 4.4)
`["Signature1", protected, external_aad, payload]` with an empty external AAD.

The unprotected header is not part of the signature, and the format therefore declares nothing about
its contents: it is the map that carries no claim, and a verifier reads no verdict out of what it
holds. Its emptiness is not enforced, because enforcing it would add a refusal with nothing behind it.
Receipts are always exactly one signature; multiparty or
countersignature variants (RFC 9338), if ever needed, would be a new format version.

## 3. Payload

| Field | Type | Meaning |
|---|---|---|
| `v` | int | Payload version, and the member that says which shape the rest of the map is. The format declares two payload versions, and this table states the members of both: the twelve fields every receipt carries beside `v`, then a required `mk`, `sd`, `cva` and `itm` at either number, and `enc` required of the newer one alone, as [`receipt.cddl`](../packages/receipt/receipt.cddl) defines. Which numbers a call reads is section 6's rule, and the map is closed, so a member a document carries that the version it names does not define is a malformed payload rather than one the reader leaves out. |
| `iss` | tstr | Issuing deployment identity. |
| `ins` | tstr | Issuing instance identity. |
| `iat` | int | Issuance time, Unix seconds: the instant this deployment's declared time source read when it signed, and the instant a verifier's receipt window is measured from. What it proves is bounded by what it is: the moment a signing process believed, and the source it believed it from, and nothing about how far that source can stand from the truth. Absent a source a deployment wired, that is the host's own clock at an uncertainty nobody measured, so an unstamped deployment signs a host claim and a verifier reads it as one. The payload carries the source and its bound beside the instant in `sd`, so a verifier never has to go outside the document for that pair and never reads the instant as a claim about a clock the receipt does not name. Where no source was wired the disclosure states that rather than omitting itself, and `unc: null` is the sentence "nobody measured how far this stands from the truth". The map is closed, and the bytes at one instant are the same bytes whatever the clock of the host that wrote them turned out to be. |
| `nce` | bstr (16) | The client nonce echoed back. See section 4. |
| `req` | bstr (32) | sha256 of the exact raw request body bytes. |
| `res` | bstr (32) | sha256 of the exact raw response body bytes, including SSE framing. |
| `mdl` | tstr | Model id, e.g. "mock-model-1". |
| `wts` | bstr (32) | sha256 digest of the deployment's weights manifest. |
| `meas` | map | `{ tee, m }`: the environment kind, one of `"software"`, `"snp"`, `"snp+gpucc"`, `"tdx"`, `"tdx+gpucc"`, plus the measurement for that kind. A TEE reports its platform-native 48-byte SHA-384 value (SEV-SNP launch digest or TDX MRTD); `"software"` makes no hardware claim and carries a 32-byte SHA-256 digest of what the deployment runs. The width is fixed by the kind, so a digest that does not match its own kind is malformed. |
| `att` | map | `{ d, ts, url }`: digest of the attestation evidence document; its timestamp in Unix seconds, which is the moment the evidence was collected, the instant a verifier's evidence window is measured from, and earlier than `iat` on a deployment that quotes per request; and a URL where the evidence can be fetched and re-verified. |
| `epk` | int | Signing-key epoch, for key rotation. A gateway publishes the value it was started with (`--epk` on signerd) and never changes it, so rotating a key means a new process with a higher epoch. What a reader checks a receipt's epoch against is the window its deployment manifest declares for that epoch (section 4.4), and section 5's step 2 is the rule that says so. |
| `tok` | map | `{ p, c }`: the two figures the serving stack reported for the call, or `{ null, null }` where it reported none. A `0` is the stack saying there were none, and `null` is that nothing was reported at all: two states, not two spellings of one, and a verifier holding these bytes and no header beside them is the reader that has to be able to tell them apart. `null` is written rather than the member left out for the one reason `sd.unc` gives for itself, that an absent figure has two readings and the document cannot say which it meant. The pair is all-or-nothing, because the usage event an upstream emits carries the two figures together: one count beside one absence claims a metering state no producer can justify, so the writer refuses to sign it and the reader refuses to parse it, each naming the pair in the sentence and answering `BAD_PAYLOAD`, which is the code this format already carries for a member that is not the shape its version names. A receipt proves who claimed a count, not that the count is right. The shape is `TokenMetering` in [`receipt.cddl`](../packages/receipt/receipt.cddl), one rule named by both payload blocks, and version 1 is widened in place to admit `null` rather than moved to a new number: a document bearing two integers parses exactly as it did before, and a reader built before the widening answers `{null, null}` with `BAD_PAYLOAD`, which fails closed rather than reading an absence as a measurement. |
| `mk` | map | `{ sch, d }`: the marking attestation, required of every receipt this format states. An absent `mk` is a malformed payload (`BAD_PAYLOAD`) rather than a reading of "unmarked": unmarked is a declared value of `sch`, never an omitted member. `d` is sha256 of the marked region exactly as the response bytes carry it, not of the whole response. The shape is `Marking` in [`receipt.cddl`](../packages/receipt/receipt.cddl), and which labels `sch` draws on, with the bytes each one marks, is section 3.3. |
| `sd` | map | `{ name, unc }`: where the issuance instant came from, and what that source declares about itself. `name` is what the source's owner calls the thing this process reads, and `unc` is the number of seconds it admits a reading can be away from the instant it names, or `null` where nobody measured. The two are one field with two values and not one field with an escape: zero is a source claiming it is right, `null` is a source saying nothing here knows whether it is, and a policy that demands a bound refuses the second rather than trusting it, which is the same pair `maxTimeUncertaintySeconds` and its refusal already treat. Both members are required, because a disclosure that could be left out is a silence and this version exists to refuse one. Nothing here carries a second timestamp: the instant is `iat`, and two owners of one signed fact is one too many. The shape is `StampDisclosure` in `packages/receipt/src/disclosure.ts`, and which label holds which field is the `StampDisclosure` block of [`receipt.cddl`](../packages/receipt/receipt.cddl) and nothing else. |
| `cva` | map | `{ col, val }`: the collateral and the validity context the appraisal of the evidence ran on, captured as they were taken in and read offline ever after. Each half is one of two shapes, told apart by the label in its `p`, and the three labels are the capture record's `CapturePresence`: `held`, `absent-at-source`, `not-taken-in`. A held slot carries `d`, sha256 of those bytes exactly as they arrived; either absence carries `r`, the collector's own sentence for why there are no bytes, and no digest, because a digest of bytes nobody held is a statement about nothing. The two absences are two labels because one is a statement about the world and the other about this collector, and a record that could not tell them apart could not be read as either. Both halves are required and neither defaults: an anchor that reads a missing half as a pass is not an anchor. No arm of either carries a verdict of any kind, because whether the collateral verifies is a question a reader asks with its own pins, and a signed document that printed the conclusion would turn custody of bytes into verification of them. The shape is `CollateralValidityAnchor` in the same file, and its mapping to these labels is that block of the CDDL and nothing else. A verifier's standards reach both counts here: `minAnchorSlotsHeld` on the client's policy names how many of the two slots must state that their material was taken in, and a document stating fewer is refused with `ANCHOR_SLOT_NOT_HELD` beside its own reasons. `minAnchorSlotsWeighed` on the same policy names how many a reader must reach and find standing as their own signed statement at the instant the record claims, and the two ways that goes unanswered keep their own codes: `ANCHOR_MATERIAL_UNREACHED` for a digest nothing reached, and `ANCHOR_MATERIAL_NOT_STANDING` for material reached that does not answer for that instant. Both weighings happen where a deployment hands the receipt over, and not in this reader, which weighs nothing a policy asked for and has to keep answering the same way for an auditor holding no policy and no date. Whether a slot stating `held` still resolves is the second question, answered by the reader and by nothing in these bytes: a payload states a digest and no bytes, and what answers for the digest depends on the container it travelled in. A pack seals the answer inside itself, in the `carried` list whose rule and refusals are below, so a reader holding one pack and reaching no vendor endpoint resolves each held slot out of the bytes the pack carries; a receipt fetched from a deployment on its own arrives with no such list beside it, and there the material is whatever the verifier holds. |
| `itm` | array | `{ t, d }` once per response item, in the order the response put its items in, and never empty. `d` is sha256 of exactly one item's bytes and of none of the framing around them; `t` is the whole number of Unix seconds the source named by `sd` read when those bytes were framed, the same source that read `iat` and the same unit. The reading is one per item and taken in the order the items were framed, so a stamp states something about an item and a source and nothing about how the bytes reached a socket: an implementation that hands a body over in one write and one that hands the same body over a frame at a time are to state the same list, because the number of readings a response consumes is fixed by its items. What the two values say about the passage of time is bounded by that source's declared uncertainty and by the second, and a reader that wants the order of the items has the array, not the difference between two of them. What an item is, where its bytes end, and which of the payload's digests covers which span is section 3.1. Chain order is this array's order and stamp order is `t`, and a reader refuses a receipt where the two disagree (`ITEM_STAMP_OUT_OF_ORDER`), which is section 5's last paragraph. `t` is never above `iat`: an item of a response cannot be dated after the document attesting that response, and a codec checking the order of a list cannot see that bound, so it is a rule a producer keeps. Where the source steps back inside one response, a producer holding its list readable has to hold the stepped-back stamp at that ceiling too, and what the reader then meets is an item dated at `iat`, or a run of items dated at the same instant, which is the reading the step back leaves behind and not a claim about the ordering of the bytes. A response that was not streamed is one entry holding the whole body, which may be no bytes at all; a stream that sent no data frame is a refusal at issuance rather than a list of none, because a run of nothing states nothing and makes the walk over it vacuous. |
| `enc` | map | Required of version 2 and named by no other version: what the bodies whose digests are `req` and `res` were on the wire. One map, two shapes, told apart by the label at `sch`: `none` states that both legs were transmitted as they came and carries no further member, and `x25519-aes-256-gcm-v1` states that both legs were sealed under the key its `pk` names. That key is 32 bytes. Nothing in this document ties it to a measurement: `att` names an attestation by its digest, its instant and the route it came from, and states no report data, so the binding a reader weighs lives in the evidence the deployment's key route serves beside the key, fetched for the key rather than for the request. A reader holding only the ciphertext still has both digest checks to run against the bytes it holds. A label outside those two is refused with `UNSUPPORTED_ENCRYPTION_SCHEME`, naming the label the reader could not interpret: the registry is closed, weighing bytes under a construction this package does not know is the confusion that answer exists for, and it is a different question from `mk.sch`'s, so it keeps a code of its own. An absent `enc` at version 2 is `BAD_PAYLOAD` naming the member, because the plain reading is a value and not a silence: a reader that took a missing member as "in the clear" would verify a document that never said so, which is the failure `mk` exists to refuse at either number. The algorithm and the key exchange are folded into the one label rather than carried as two members that have to agree with each other and with nothing else. No shipped gateway signs the newer number: the deployment path writes the older one, and what this package does at version 2 is read a document a caller states and encode one it is handed. Which labels `enc.sch` draws on, and what each one makes `req` and `res` digests of, is section 3.4. |

**There is no shorter receipt to fall back to.** A gateway signs `v: 1` and nothing else, and the condition
that decides whether it signs at all is one test of the response's bytes rather than of the deployment that
served it: the framing of section 3.1 reads at least one item out of what the client was handed, which is true
of every buffered body and of every stream that said anything in a `data:` frame. A stream that sent no data
frame is not served, because `itm` would have to be the empty list this table says the format refuses and
there is no version left that states such a response truthfully: the issuance stops, and the response is
destroyed rather than terminated. A reader that learned a deployment's wiring, its collector or its tier from
a `v` would still be reading a statement the document never made.

What the three added members state is what the issuance knew, including that it knew nothing. `sd` names the
source this process read `iat` from, which is a thing every process has, and the bound that source declares
about itself, which for a host clock is the sentence that nobody measured it; each item's `t` is a reading of
that same source, taken as that item's bytes were handed over. `cva` says what became of the collateral and
the validity context the appraisal of the evidence ran on, and on a gateway that captures nothing it says so:
`not-taken-in` in both slots, with the reason naming the site that took nothing in. That value is one the
member was designed to hold, and it is not a placeholder: withholding the version, or leaving the member out
until something is wired that could fill it, returns the gap to silence, which is the reading every required
member of this payload exists to refuse. A gateway whose deployment wired a reader of a cached appraisal
answers out of what that read returned rather than out of this default: a digest the cache held inside the
window the vendor document itself named becomes a `held` slot, and each way of not holding one names which
way it is, quoting the instants the appraiser's clock read and never the issuance clock's. The appraisal
that fills such a cache runs off the request path, which is what lets an issuance author a `held` slot
without a request path reaching a vendor. An anchor's `held` digest is no better on its own, since material
that cannot be resolved when the retention duty still runs attests a claim nobody can weigh. Whether either
state is acceptable is a verifier's policy, reached beside the bound on the stamp source and stated in the
refusal it gives, and the payload carries no field for it because a producer that decides the standard is
grading its own work.

Three readings weigh that pair and they answer three questions. A claim served beside a record comes off the
record: it carries that record's own `sd`, its name and its declared width together, so a deployment that
rotated its clock after a stamp was taken states the source that record names rather than the one it reads
now, and the width an edge verdict is measured against is the width the issuance declared about its own
source. The deployment states the other half: `timeSource()` on either live arm answers the source that
deployment was configured to read, which is the clock its retained set is cut by and the pair a caller on
the issuance side hands over with the stamp. A copy answers a third way and declines one of the two fields:
an inspection of one names the source each record discloses and states no width for it, even where that
record states one, because the copy carries the issuance's disclosure and none of the deployment's
configuration, and an edge weighed against a bound this reader never held would be a verdict about a
deployment it never met. None of the three turns a count into another count: what a copy holds and what a
deployment retired stand in separate members, the separation section 5.3 publishes as a manifest's
`retained` and `retired` blocks, one naming what the store holds and the other what left.

All integers are non-negative. Every one of them is a CBOR integer as well: the payload is decoded
where no floating-point number may appear, at any depth, so a `tok.p` written as the float `128.0` and
an `iat` written as the half-precision negative zero `f9 80 00` are malformed payloads (`BAD_PAYLOAD`)
rather than 128 and 0 read loosely. The positions are `v`, `iat`, `att.ts`, `epk` and `itm.t`: four the
normative CDDL writes `int`, and the version it writes as the integer literal `1`, which a `1.0` does
not become. Three more positions take `null` beside an integer: `sd.unc`, and each figure of `tok`. The
decode reaches each of them the same way it reaches every other value of a map whose every member the
file names: a float there is refused, and no reading of "or nothing" is offered in its place. The writer
that issues a receipt keeps the same rule from its own side, and `encodeCanonical` in this repository
is where it does so: negative zero has one canonical integer spelling, the one `0` gets, so a float
standing at one of these positions is a document another implementation wrote and never one this
package signed and could not read back. The width of the rule is the table above and no more: it
names every member of the payload and of the maps inside it, and none of those positions is written
as a float. A bignum is refused too, and twice over: the canonical encoding this format requires
rejects the bignum spelling of any value a plain integer can hold, and one it cannot is outside the
range the numeric positions above are read in, so it arrives as a value no position here takes. Maps use
bytewise canonical key ordering per RFC 8949 CDE.

### 3.1 Hash definitions

Three spans of one response are digested, and a reader has to know which member is which:

| Member | The bytes it is the sha256 of | Carried by |
|---|---|---|
| `res` | the whole response body exactly as transmitted, framing included | every receipt |
| an item's `d` | one item's bytes, and none of the framing around them | every receipt |
| `mk.d` | the marked region, wherever the response carries one; under `sch: "none"` the empty input | every receipt |

All three are computed over raw bytes on the wire, before any decoding:

- `req` = sha256 of the request body exactly as transmitted. Two JSON bodies that parse to
  the same object but differ by a byte produce different `req` values. On a streamed completion
  the gateway adds one metering member to the body before forwarding it, unless the caller asked
  for it first, so the provider is handed a re-serialised body carrying that member while `req`
  names the caller's own bytes; the rewritten body carries every other member of the caller's
  request, in the gateway's own spelling of them. A streamed body past the metering bound
  `STREAM_USAGE_INJECTION_MAX_BYTES`, stated in [configured-values.md](configured-values.md), is
  forwarded as it arrived and carries no added member, because the copy the ask costs is what that
  bound declines. A reader comparing a receipt against a provider's request log accounts for that
  added member and for the spelling, not for the content.
- `res` = sha256 of the response body exactly as transmitted. For streaming responses this
  includes every SSE frame, separator, and terminator, not only the concatenated `data:`
  payloads.

A line ending in a framed response is a line feed, a carriage return, or that pair together. `res`
covers whichever the response used, and the item list is read at those same endings, so a verifier
holding the bytes a client received rebuilds the items the gateway attested rather than a different
set. A verifier that guesses the rule instead, by splitting only at line feeds, decodes one item from
a response whose client decoded two and finds digests it cannot reproduce over bytes nobody edited.

A frame is one `data:` line and the blank line after it, and a marked response writes its mark as a
frame of its own: the bytes ahead of it close the frame they are in, whether the response's own
framing did that or the mark had to. No line of a marked stream therefore carries two `data:`
prefixes, and the line a mark sits on holds one frame's payload. The frame end is framing in the
sense this section uses the word: inside `res`, outside every item, and dispatching an event whose
line the upstream had already written. Where a completion reached its end with the last line of a
frame open, what the client holds is the upstream's bytes, the frame end that closes them, the mark
frame, and nothing else this gateway added.

An item is a protocol item and not a transport accident: one `data:` frame of a streamed response,
which is the bytes after that field name and after the one space it writes, up to the line ending
that closes the frame as defined just above. The `data: [DONE]` frame ends a stream instead of being
said by one, so it contributes no item. A response whose content type is not `text/event-stream` is
one item holding the whole body, which may be no bytes at all. A line that is not a `data:` line, an
`event:` or `id:` field, a comment, the blank line that closes a frame, contributes no item either.
The sentinel ends the stream wherever it sits rather than only at the end of the body, and what
follows it is still a response: a `data:` frame after a sentinel is one more item, and its bytes are
inside `res` exactly as the frames before it are. One client stops at the terminator and never reads
what follows and another reads the whole body, so a receipt that attested per-item instants has to
attest the frames the bytes hold rather than guess which of the two a particular reader became.
`extractMarkedRegion` in `@ashaveri/receipt` is the executable form of the marking rule and
`frameResponse` in the same package is the executable form of this one; the framing is stated there
rather than written out twice, and `packages/fixtures/data/res-v1.json` publishes the bytes for both
shapes of response.

That last pair is the fact a port most easily gets backwards, so it is stated plainly: `res` and each
item's `d` are two hashes over one transmitted byte string, both recomputable by a reader holding the
response, and neither recomputable from the item list alone. The framing bytes are outside every item
by definition, which is what the published `streamed-payloads-without-framing` vector exists to show:
concatenating the item payloads and hashing the result is a different digest from `res` over the same
response. A verifier handed an item list and no response can check nothing about it.

This is why the gateway signs the bytes it forwarded, and the client hashes the bytes it
received: any difference, including a transport-level re-encoding, breaks verification.

Both rules are published as vectors a reimplementation can check itself against:
`packages/fixtures/data/req-v1.json` for `req`, and `packages/fixtures/data/res-v1.json` for
`res`, including a streamed response whose framing is inside the hash. How to read those
files, and what they do not settle, is in [vectors.md](vectors.md).

### 3.2 Environment kinds

`meas.tee` names what is vouching for the measurement, and `meas.m` is that thing's native
output. Kind and width are therefore one decision, not two that can drift apart:

| `tee` | `m` | Meaning |
|---|---|---|
| `"software"` | 32 bytes | No TEE. SHA-256 digest of what the deployment runs. |
| `"snp"` | 48 bytes | AMD SEV-SNP SHA-384 launch digest. |
| `"snp+gpucc"` | 48 bytes | SNP launch digest, where the accelerator half of the label is proven by the device report in section 4.6, not by this digest. |
| `"tdx"` | 48 bytes | Intel TDX SHA-384 measurement (MRTD). |
| `"tdx+gpucc"` | 48 bytes | TDX MRTD, where the accelerator half of the label is proven by the device report in section 4.6, not by this digest. |

`+gpucc` says the deployment also runs a GPU in confidential-computing mode, proven by a device
report that answers the same challenge as the platform quote. It names no card generation on
purpose: the device certificate chain inside that report already names the silicon precisely, and
a label that named a generation would be a false claim on the next one.

A decoder rejects a pair that disagrees, in both directions, even when the signature over it
is valid: a 48-byte digest claiming `"software"` and a 32-byte digest claiming a TEE are both
malformed. Enforcing the width per kind is what keeps a deployment from making a hardware claim
it cannot produce hardware evidence for. `"software"` exists so a deployment with no TEE can say
so in the same field without borrowing a value it does not own.

### 3.3 Marking schemes

`mk.sch` is a label from this table and from nothing else. What a label marks is settled here, in a
document a stranger may read, rather than inside the software that writes a mark: a detector
belonging to a customer, an auditor or a competitor has to arrive at the same span of bytes that the
receipt digested, and a writer that hashes one span while a reader hashes another agree with
themselves and disagree with each other, with nothing to show for it but a digest that does not match
over bytes nobody edited. `extractMarkedRegion` in `@ashaveri/receipt` is the executable form of these
two rows, and it is the module the gateway writes from and the live client checks with, so the
published rule and the running one are one rule.

| `mk.sch` | What it declares | What a verifier looks for, and what `d` is the digest of |
|---|---|---|
| `"none"` | No region of this response carries a marking, which is a claim about the bytes rather than an absence of a field | No `provenance-v1` region in the response at all. The marked region is the empty input, and `d` is sha256 of zero bytes. A response that does carry a marked region is refused over a `"none"` receipt, so a backend that marks its own output bites a deployment that marks nothing. |
| `"provenance-v1"` | The response carries one machine-readable marking, and that marking says the content it accompanies was generated | Exactly one region, and `d` is sha256 of exactly its bytes and of nothing beside them. In a buffered completion the region is one top-level member: its name, its colon and its value, spelled as the body carries them. In a stream the region is one `data:` field line, its terminator excluded, whose payload is a completion chunk carrying an empty `choices` beside that same member. |

The region is found structurally, and the writer keeps it findable: a mark on a stream is written as a
frame of its own, with the frame the upstream left open closed ahead of it, so the line the rule names
holds one `data:` prefix and one payload. A line that two frames share is not a region, is not what any
client's parser produces a frame from, and is not a shape a marked response is written in.

The marked region of a `provenance-v1` response is this member:

```json
"ashaveri": { "marking": { "sch": "ashaveri/provenance-v1", "gen": "ai", "at": 1772000000 } }
```

`gen` says the accompanying content was generated, `at` is the marking time in whole Unix seconds,
and the whole number is load-bearing because the member's own text is what `d` hashes: a fraction, or
the negative zero a floating-point spelling keeps, would be baked into the digest as a document no
reader can reproduce from a timestamp.

Four things follow from the table, and a detector needs them all:

- **The frame is a chunk, not a bare frame.** The `choices` array has to be present and empty, which is
  what makes the marking one more chunk to anything accumulating a completion off a stream. Measured,
  not assumed: a frame that is neither a chunk nor the sentinel is delivered whole by that accumulator's
  iterator and then breaks it, after content has already reached the caller
  (`packages/sdk/test/unknown-response-members.test.ts`). A mark that costs the customer their
  completion is not a mark.
- **Exactly one region, so two is a refusal.** A response carrying the shape twice, which is what an
  upstream that marks its own output writes, has no marked region, because a verifier would have to
  choose which one the receipt meant. Zero and two are both answered `MARK_MISMATCH`, the code the
  field exists to have, and neither is ever `INVALID_SIGNATURE`.
- **A label is bound to one byte shape for as long as it exists.** A shape change takes a new label
  rather than re-pointing an old one, because a detector that read the first spelling would read the
  second one's bytes and find them satisfactory. An unknown label is `UNSUPPORTED_SCHEME`, raised by the
  parser before a payload is read, which is the refusal that stops a verifier guessing at a rule it has
  never been given. Adding a scheme is one row above and one entry in `MARKING_SCHEMES`
  (`packages/receipt/src/receipt.ts`); it is not a payload version, and `v` does not move for it.
- **Two spellings, one scheme.** The registry label is `provenance-v1`; the member carries
  `ashaveri/provenance-v1`. They are one scheme written for two readers: the member is bytes of a
  transcript that anyone may republish, where a name worth looking up needs an owner beside it, and
  `mk.sch` is a field of a document that already names its issuer in `iss`. Locating a region is
  structural and never reads that text; the text is what tells this marking apart from an unrelated
  extension of somebody else's that happens to share the member name.

What the registry does not do is certify a mark. A region bearing a known label is not thereby
genuine: anyone can type the member, and a mark standing alone in a transcript is a string with no
verifier. What makes one this deployment's is `d` inside a signed payload whose `res` covers the bytes
around it, which is why the pair is checked together and why neither half is the evidence on its own.
And what a verifier needs is the bytes: a reader holding the words alone, pasted out of a chat window
or retyped, has no region to look for, which section 6 of [threat-model.md](threat-model.md) states as
a limit rather than as a gap on a roadmap.

#### The disclosure record

A marking attests a region; it does not say who owed a notice beside that region, which duty the
notice answers, or what became of the mark when the content was copied, rendered and exported. The
disclosure record states those things. It is a JSON document a deployment writes beside the receipt,
read and written by `parseDisclosureRecord` and `disclosureRecordBytes` in `@ashaveri/receipt`, and it
carries no signature: its trust arrives from whoever hands it over beside the receipt it speaks of,
the same split the retention manifest states in section 5.3. The payload's member set does not move
for it; the record is a document about disclosure, not a new mark.

The layout, version 1, every member required, in this order:

| Member | What it states |
|---|---|
| `v` | The layout version, `1` |
| `obligor` | Who owed the notice, named as the deployment names itself |
| `duty` | One duty pointer from the registry below |
| `scheme` | A marking scheme label from the table above, the same registry `mk.sch` reads |
| `served` | The notice text served (`kind: "text"` beside `text`), or the marked region named by its sha256 (`kind: "region"` beside `sha256`, the digest `mk.d` carries). A region beside `scheme: "none"` is the record contradicting itself, and is refused |
| `transformations` | A non-empty list of the transformations the content path was tested through, each a `name` and an `outcome`: `detectable` where the extraction rule still locates exactly one region after the transformation, `not-detectable` where it does not, `untested` where the transformation is named and no run through it exists. An unsupported transformation is recorded rather than omitted |
| `limits` | The limits sentence below, verbatim. A record wording its own limits is refused |

The duty pointers, each a pointer for counsel rather than a conclusion:

| `duty` | The provision it names |
|---|---|
| `ai-act-50-1` | AI Act (Regulation (EU) 2024/1689), Article 50(1) |
| `ai-act-50-4` | AI Act (Regulation (EU) 2024/1689), Article 50(4) |
| `ai-act-50-5` | AI Act (Regulation (EU) 2024/1689), Article 50(5) |
| `difc-reg-10-2-2-b` | DIFC Regulation 10.2.2(b) |
| `kr-enforcement-decree-23-2` | Korea Enforcement Decree 23(2) |

Whether a duty applies to a deployment, or was met by what it served, is a judgment this layout does
not make, and the record's own language says so. A label outside the pointer registry is refused as
`DISCLOSURE_RECORD_UNKNOWN_DUTY`; a scheme label outside the marking registry is refused as
`UNSUPPORTED_SCHEME`, the one code that registry owns at either position; every other structural
refusal is `DISCLOSURE_RECORD_BAD_DOCUMENT`, and a version no layout reads is
`DISCLOSURE_RECORD_UNSUPPORTED_VERSION`. The rows are in [error-codes.md](error-codes.md).

The limits sentence every record states, and every detection answer prints:

> This record describes a marking in a JSON transcript region, not a pixel or audio watermark. A
> reader holding only the text of a completion, copied or retyped out of the transcript, has no region
> to look for and cannot prove the mark from those words. The duty pointers name provisions for counsel
> to weigh, not conclusions that a duty applies or was met.

Detectability and digest agreement are two questions. A transformation that re-serializes a completion
keeps the member findable while spelling its bytes differently, so the region is still detected and
`mk.d` no longer matches it; a transformation that renders the completion's text or exports it as plain
text carries no member at all, so the rule locates no region. The record's outcomes answer the first
question, and the verification algorithm in section 5 answers the second.

The public detection path is `ashaveri detect-mark <receipt> --response-body <file> --key <b64url>...`,
beside `verify-receipt` in `packages/cli`. It verifies the signature, recomputes the response digest
against `res`, locates the region by `extractMarkedRegion`, and compares the region's digest against
`mk.d`, in the client's own order, and prints what the pair establishes beside the limits sentence
above. A response carrying no region where the receipt claims one, which is what a direct provider
bypass leaves when no mark was inserted, is refused as `MARK_MISMATCH`. The command reads no policy and
consults no clock; the nonce, the request digest, the policy pins and the age windows stay the questions
`verify-receipt` answers. The published vectors of the record, its refusals, and the transformation
outcomes measured over the fixture content path are `packages/fixtures/data/disclosure-record-v1.json`,
indexed in [vectors.md](vectors.md). The same file records, in its `rule.realContentPath` block, one run
of that completion through applications outside this repository: a client's fetched copy of the served
body still carries exactly one region, and the browser's rendering of it, the PDF that browser exported,
the text two applications took out of that archive, and the text an optical engine read off a raster of
the page carry none. Run against those later stages beside the receipt that attests the served bytes, the
command refuses at the response digest before any marking question is reached, which is the gate doing
its work rather than a verdict about the mark.

### 3.4 Encryption schemes

`enc.sch` is a label from this table and from nothing else, at the payload version that names the
member. A label names a whole construction rather than two of its parts, because a reader that was handed
an algorithm and a key exchange separately would still have to decide whether the pair was ever meant to
be read together, and a document whose meaning is assembled by its reader from two members is a document
whose meaning depends on which release wrote it.

| `enc.sch` | What it declares | What a verifier weighs |
|---|---|---|
| `"none"` | Both bodies this receipt digests were transmitted as they came, which the document states rather than leaving a reader to read an absent member as a statement | `req` and `res` are digests of the request and the response as section 3 describes them, over the bytes the client held |
| `"x25519-aes-256-gcm-v1"` | Both bodies were sealed under the key the arm's `pk` names, from an X25519 shared secret, with AES-256-GCM on each leg | `req` and `res` are digests of the ciphertext as it was transmitted, and `pk` is a 32-byte key this document names but does not bind |

Two absences, each refused in its own way. A version 2 payload with no `enc` is a malformed document
(`BAD_PAYLOAD`, naming the member and the version that requires it), because the plain reading is the value
`"none"` and a member a reader could leave out is a silence the reader would have to guess at, which is the
same reason `mk` is required and the reason section 6 states both together. A label outside these two rows
is `UNSUPPORTED_ENCRYPTION_SCHEME`, which is a different answer from `UNSUPPORTED_SCHEME`: a reader able to
look for a mark is not therefore able to look for a cipher, and which registry a label was weighed against
is the fact a deployment has to act on.

The session arm carries `pk` and the plain arm carries nothing beside its label, so which member list stands
behind `enc` is decided by `enc.sch`, and no single list answers for both. That is the same closure the two
halves of `cva` are read under, and the refusal names the position it reached.

What this table does not do is prove a key. `att` states a digest, an instant and a route, and no member of
a payload states what that evidence's report data carried, so a session document names a key and leaves its
binding elsewhere: the attestation a deployment's key route serves for that key is the document that answers
for it. A reader that wants the key tied to a measurement asks that second document, and a reader holding
only ciphertext can still weigh both digests against the bytes it was handed, which is the whole of what a
receipt claims about either leg.

## 4. HTTP protocol

Receipts ride alongside an OpenAI-compatible chat completions API. The paths in this section are
relative to the deployment's base URL, the value a client configures as `baseUrl`, and a signerd
deployment mounts each one under `/v1`: on such a gateway the receipt route is
`GET /v1/receipts/<receipt-id>`.

### 4.1 Request

The client POSTs to `/chat/completions`. A deployment that requires a proof of possession refuses
the request before any inference runs unless it carries an `Authorization` header that names a
credential and signs the request:

```text
Authorization: Ashaveri-PoP credential=<id>, ts=<seconds>, sig=<base64url>
x-ashaveri-nonce: <base64url, 16 random bytes>
```

The header carries the credential id, the request timestamp, and the signature, and nothing else
about the credential: the id is looked up in the deployment's own credential set, and the signature
proves the caller holds the key that id names. `sig` is the Ed25519 signature over a signing string
of six components joined by `\n`, in this order:

1. the scheme string `ashaveri-pop-v1`,
2. `ts`, the same Unix-seconds value the header carries, written in decimal,
3. the nonce as unpadded base64url, exactly the sixteen bytes in `x-ashaveri-nonce`,
4. the HTTP method, upper-cased,
5. the request target the client actually sent, the path and query including the deployment's mount
   prefix, so `/v1/chat/completions` on a signerd gateway,
6. the lowercase hex SHA-256 of the request body, or of the empty byte string when the request has
   none.

The gateway checks that signature against the key the named credential holds. It also requires the
request to be fresh: a `ts` further from the gateway's own clock than the deployment's tolerance, in
either direction, is refused, and 120 seconds is what a deployment that sets nothing runs with. On
this deployment the nonce is not something the gateway invents. A proof-of-possession request whose
`x-ashaveri-nonce` header is absent, or is not unpadded base64url for sixteen bytes, is refused with
`AUTH_NONCE_MISSING`, and the bytes in that header must be the same sixteen that went into
component 3, because the signature covers them. The published proof-of-possession vectors in
`packages/fixtures/data/pop-v1.json` all carry one fixed `ts` chosen for reproducibility rather than
plausibility, which sits outside the 120-second window above, so a verifier that applies the
freshness rule refuses those authorizations on the timestamp alone even though each signature
verifies over the published signing string.

A deployment that runs in bearer mode admits the same completion without a signed header. There the
client MAY omit `x-ashaveri-nonce`, and a gateway that does not receive it generates its own nonce;
a receipt made over a generated nonce carries no anti-replay value for the client, because the
client never chose it. A header that is present and unreadable is not replaced: the completion
handler answers 400 for it, so a bearer client that sends a nonce had better send sixteen bytes of
it.

### 4.2 Response

Responses carry one additional header:

```text
x-ashaveri-receipt-id: <id>
```

The id is a handle to bytes only this gateway holds, not a proof: only the issuing deployment
resolves it to a receipt, its second half is fresh randomness nobody can guess, and it is the key
the store is looked up by. It is not, however, opaque about where it came from. The id is 48
lowercase hex characters: the first 16 are an eight-byte tag the gateway derives from the minting
credential's id, and the remaining 32 are the random bytes. Anyone holding the id can read that
tag off its front, so two ids that share the prefix were minted by the same credential: the id
links receipts to each other even to a reader with no secret. Recovering which credential a tag
stands for takes the key the gateway derives tags under, which the deployment keeps, so an id on
its own does not hand a stranger a name. Fetching the bytes the id points at needs the `read`
scope and the tag check described in section 4.7.

### 4.3 Fetching a receipt

```text
GET /receipts/<receipt-id>    -> 200 application/cbor, receipt bytes
                              -> 404 if unknown
```

Gateways may register a receipt shortly after the response body completes; clients should
retry briefly on 404. How long a receipt stays fetchable is the gateway's choice and the
protocol does not carry that answer, so treat an id as a handle rather than a proof. A signerd
started with `--receipts-dir` appends each receipt to a hash-chained file on that volume and
keeps it for 184 days by default, or until 10,000 later receipts push it out as the durability bound on that
volume, whichever comes first. That period is the deployment's own to name, and `--receipts-days` is the
flag that names it: 184 days is what a run falls back on when nothing was said and not a minimum this
repository enforces, while a window shorter than the period that same deployment wrote into its own
instruction record stops the start and names the flag to raise. A store that has reached that bound, and whose retained receipts' own
stamps show the bound cannot cover the period configured beside it, refuses to open rather than serve the
shorter window it can hold, and names the two numbers that disagree and how far short the bound is. How
many receipts one query holds at a time is a separate count, the serving bound, and it retires nothing:
a walk over a window holding more receipts than it is answered in batches and returns all of them. A
walk returns every record whose payload its decoder reads, and states the ones it declines beside them: a
record whose payload states no source this build can read is named, counted and coded in the walk's
`refusal` answer rather than ending the walk, because the records behind it in the chain are proved and
`GET /receipts/:id` answers their bytes untouched. One
started without the flag
keeps receipts in process memory and serves none
of them after a restart. Fetch the bytes and keep them if the proof has to outlive the
deployment.

### 4.4 Deployment manifest

```text
GET /deployment-manifest    -> 200 application/cose, a COSE_Sign1 around the document below
                           -> 200 application/json, the document below, on a deployment that
                              was handed no key to seal it with
```

The document is the same in both shapes, and the shape says what a client may conclude about it:

```json
{
  "v": 1,
  "iss": "ashaveri-mock",
  "ins": "mock-instance-1",
  "epk": 0,
  "keys": [
    {
      "kid": "<64 hex chars>",
      "alg": "Ed25519",
      "publicKey": "<base64url, 32 bytes>",
      "epk": 1,
      "validFrom": 1772000000,
      "prev": "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
    },
    {
      "kid": "<64 hex chars>",
      "alg": "Ed25519",
      "publicKey": "<base64url, 32 bytes>",
      "epk": 2,
      "validFrom": 1772600000,
      "prev": "<64 hex chars, the digest of the entry above>"
    }
  ],
  "models": [
    { "id": "mock-model-1", "wts": "<64 hex chars>" }
  ],
  "meas": { "tee": "software", "m": "<64 hex chars>" }
}
```

`keys` lists the Ed25519 public keys the deployment signs receipts with, each under the same kid its
receipts carry. A verifier reads such a key as untrusted input and checks signatures against it under
the strict (RFC 8032) rule, so a key of small order and a signature whose encoding is not canonical are
refused instead of accepting every message. `models` lists model ids with the weights digest each receipt
for that model must carry. `meas` is the launch measurement the deployment claims, and its width follows
from its kind: 96 hex characters for an SEV-SNP launch digest or a TDX MRTD, 64 for a `"software"`
deployment that has no hardware measurement to report. The example above is a mock deployment, so it
reports `"software"`.

The three optional members of a `keys[]` entry are the deployment's rotation history and the chain that makes
it readable one entry at a time. An entry names the
epoch its key signed under (`epk`) and the first instant at which the deployment accepts a signature from
that epoch (`validFrom`, unix seconds); the last instant is never written down, because two members that
must agree with each other are two chances to publish a gap and an overlap. It is the `validFrom` of the
epoch above, and no published end for the highest epoch. Windows are half-open in the same direction the
pack's span is: a receipt stamped at exactly a successor's start belongs to the successor. An entry
carries all three members named in this section and the next, or carries none of them, all entries of one
manifest agree which shape they have, one epoch cannot be declared with two different starts, and epochs
ascend in the order their starts do; a manifest that breaks any of those is refused rather than read. With
neither member the deployment states no history at all, which is what every manifest published before this
section's rule was written carries, and which is reported to a client as no declared windows rather than as
an endless one.

A declared entry carries a third member, `prev`: the digest of the entries above it, so that a reader can
check the history it is handed one entry at a time instead of trusting a count of rows. Two spellings are
fixed here because two implementations have to agree on them byte for byte.

- **The rendering.** `JSON.stringify` of an array holding one object per declared entry above this one, in
  published order, each object carrying exactly `kid`, `publicKey`, `epk` and `validFrom` in that order and
  nothing else. `alg` is left out because the rule above pins it to the one suite this format signs with,
  and `prev` is left out because it names the position rather than being an input to it. A member a later
  version adds is left out for the same reason the manifest's parser is open: a chain that grew whenever
  the document grew would turn every older entry's digest into a fault.
- **The digest.** sha256 over the UTF-8 of that text, written as lowercase hex, sixty-four characters.
- **The first entry.** The digest of no entries at all, which is the sha256 of the two characters `[]` and
  is stated as one constant so that a fresh volume and a rotated one begin from the same text rather than
  from whatever a first implementation hashed:

```text
4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945
```

`packages/fixtures/data/manifest-v1.json` publishes that number as `layout.genesisPrev`, pins it against
every `prev` its rows carry, and `packages/receipt/src/manifest-chain.ts` ships the one function both the
writer and the reader call. A reader recomputes the digest at each position and refuses the document where
one differs, naming the entry and both numbers, because whether a history stopped chaining because a row was
cut or because a row was rewritten is the question an operator can act on. Nothing in this rule asks a
reader for a second document: the chain is a statement about the bytes in hand, and a document that declares
no windows states no digests either.

The epoch journal beside a deployment's volume chains its own entries too, and its digest is not the one
published here: `gateway/src/epoch-journal.ts` covers each entry's `stamped` declaration as well, and a
manifest serves no stamp declaration, so a manifest carrying the journal's value would state a digest of
bytes its reader cannot rebuild. The two agree at the first entry, where both prefixes are empty, and part
from the second.

What a deployment that keeps its receipts on a volume answers at that route is the wider document, because its
members fill themselves. A deployment that keeps its receipts on a volume keeps an epoch journal beside them: `gateway/src/epoch-journal.ts`
records one entry for every signing epoch this gateway has served under, taking each field from the only
process that can state it, the key it signs with, the epoch it was started at, and the instant it first served
there. A boot under an epoch the journal already names records nothing at all, so the history is what a
deployment lived rather than a table somebody typed, and rotating a key means a new key path, a higher
`--epk`, and a restart. `gateway/src/server.ts` publishes the entries that journal holds as the `keys[]` above, each row carrying the
epoch, the instant that epoch's signatures became acceptable and the digest of the rows above it, and the
manifest route seals them with the rest of the document. A history is
never served unauthenticated: a journal naming more than one epoch behind a deployment that was handed no
manifest signing key stops the run rather than publishing a statement about retired keys that signs nothing.
An epoch the journal never recorded stays unrecorded, because there is no route to a window that no process
served under: a receipt from before the journal arrives at a document that names its epoch nowhere and is
refused by the rule above, which is the honest answer and not a forgery of one.

Before this writer existed, nothing in this project filled the two members, and that is still the shape of every
manifest published before it: the shipped binary answered that route with the one key a process
stood on, and a reader saw no declared windows rather than a claim that today's key has always been
the key. A deployment that wants its document attributed publishes it sealed, and that path is
shipped in published code rather than left to a service Ashaveri runs: `sealDeploymentManifest`
renders and signs the sealed form the manifest route can serve, `isSealedDeploymentManifest`,
`decodeSealedDeploymentManifest` and `verifySealedDeploymentManifest`
read it back, `adjudicateReceiptEpoch` in `packages/sdk/src/epoch.ts` applies the rules above and is what a
client reaches through `gateway.ts`, and `packages/fixtures/data/manifest-v1.json` publishes both the accepted
windows and the shapes this section refuses. No other artifact of this project carries the mapping from a key to
an epoch and a start: the epoch inventory names the run it describes and states no copy of a manifest's key
list, as its own layout says, because which keys are trusted is a reviewer's designation and not a fact one
document hands another.

`epk` at the top level is the epoch this process stamps new receipts under; the windows in `keys[]` are
what a reader checks a past receipt against. Section 5's step 2 is what adjudicates the two.

A sealed response is a COSE_Sign1 (RFC 9052 section 4.2), tagged 18 and encoded with deterministic CBOR,
whose protected header carries the three labels section 2 names and whose `typ` is
`"ashaveri/deployment-manifest"`. Its payload is the JSON document above as UTF-8, signed byte for byte:
no re-encode, no key order chosen on the way, so what a client verifies is what it read rather than a
rendering of it. [`packages/receipt/manifest.cddl`](../packages/receipt/manifest.cddl) is the normative
statement of that container and
[`packages/receipt/schemas/manifest-v1.schema.json`](../packages/receipt/schemas/manifest-v1.schema.json)
its display twin, in the same pair the receipt and the pack form. The content type is not decoration: a
deployment signs receipts, packs of receipts, exports of originals, and this document, all four as
`COSE_Sign1` over four elements with an Ed25519 signature, and each of them verifies cleanly under a key a
reader trusted. The
field that says whether a reader is holding an attestation about one response or a deployment's statement
about itself is `typ`, and each reader refuses the other's document before it consults a key.

What a client may conclude follows the document it was handed, and nothing follows from the transport:

| Served | Key this client designated for signing manifests | Conclusion |
|---|---|---|
| sealed, verifies under the key its header names | yes | The document is the deployment's own statement. Its issuers, keys, epochs and measurements are attributed, not assumed. |
| sealed, does not verify under that key | yes | Fatal, `MANIFEST_SIGNATURE_INVALID`. A body that moved after it was signed is evidence about nothing. |
| sealed under a key none of the designated ones answers to | yes | Fatal, `MANIFEST_NOT_AUTHENTICATED`. The caller named who may sign this document and was handed a seal made by somebody else. |
| sealed, no key designated | none | Read, and reported as unauthenticated: this client holds no key to check a seal against, so it can say nothing about the bytes being whole and nothing about who wrote them. |
| unsigned | yes | Fatal, `MANIFEST_NOT_AUTHENTICATED`. A caller that designated a signer was handed a document with no signature to check. |
| unsigned | none | Read, and reported as trust-on-first-use, which is the state a deployment that was never handed a manifest key is in. |

A check runs only where a key designates one, which is why the middle three rows split the way they do.
A client that designates nothing cannot tell a whole seal from an edited one, and it is not asked to
believe either: it reads the document, records that the document rests on nothing, and lets the pins inside
it fail checks as they always have.

The key a wrapper is verified under is designated in `AshaveriPolicy.manifestKeys` and never in its
`keys` map, and that separation is the substance of the first row. The manifest is the document that
states which keys sign receipts, so a manifest verified under a receipt signing key would let one
compromised signing key rewrite the rotation record meant to retire it. A wrapper that verifies under a
key the policy pins only for receipts is reported as unauthenticated, which is why an unsigned manifest
and an unattributed one are the same refusal: neither is a document this client can attribute.

The last two rows are why an unsigned manifest stays served rather than withheld. Strict-mode pinning is
what gives such a document weight: its values are pins to be met rather than facts to be believed, so an
unverified manifest can fail a check and cannot open one. A deployment that has not been handed a
signing identity is therefore still verifiable by a client that pinned its receipt keys out of band, and a
client that pinned nothing says so out loud instead of quietly believing what it read.

#### Re-reading this document

A client caches the answer at this route, because a manifest is a deployment's statement about itself rather
than a per-request value. Two things can then go wrong at the cache, and they need opposite answers: a read
that failed must not be kept, and a read that succeeds must not be replaced by an older one.

**A failed read states nothing, so it is not kept.** A transport error and a non-2xx status at this route say
only that this fetch did not reach the deployment, and either one is answered by the next call fetching again;
a client that held onto the failure would be holding a verdict it was never given, for as long as it lives. A
read that resolved is kept, and one fetch answers every use of the document by that client, including a caller
that asks what the seal was worth after asking what the document said. Callers waiting on an attempt in flight
share that attempt and are refused with it, so the retry rule costs no extra request.

**A refresh cannot move a client to an older document.** `GatewaySession.refreshManifest` re-reads this route
through the reader above, so a served document is authenticated before it is ordered, and adopts it only when
its `epk` is not below the `epk` of the document the client holds. That is the ordering rule and the member it
uses: a gateway publishes the epoch it was started with and never lowers it, so a document naming a lower
epoch is a stale answer at this route rather than a rotation, and adopting it would retire keys and epoch
windows the client has already been given. The refusal is `MANIFEST_EPOCH_DISAGREES` and the held document
stays in place.

**A refresh cannot shorten the history a client holds either.** The ordering member compares one number, and a
deployment started on a fresh volume raises that number while its journal remembers nothing of the epochs before
it. The document such a volume serves is well formed on its own terms: each row digests the rows above it *in
that document*, the first states the digest of no entries, and the chain check above passes over it. So
`refreshManifest` weighs the served chain against the chain held as well, and adopts the document only when every
epoch-shaped entry the client has adopted appears in it at the same position of the chain, carrying the same
`kid`, `publicKey`, `epk`, `validFrom` and `prev`. The served chain may add entries above those; it may not drop
one, move one, or re-declare one under another key. The refusal is again `MANIFEST_EPOCH_DISAGREES`, and it
names the epochs that stopped being declared, because two statements of one rotation that disagree is the
refusal that code already carries. A client that has adopted no history enforces nothing here, which is the case
a deployment meets the first time anyone reads it: a fresh volume's one-entry history states the genesis digest
and a fresh client adopts it, because a client that refused it would be a client no new deployment could ever
use.

What no document states is whether an epoch it omits was retired or never existed. Section 4.7 records that a
retired seed re-namespaces every receipt id at once, so a deployment drops a retired epoch from its served
history because the volume it runs on recorded no such entry, while a client refuses the same disappearance
because it holds receipts signed inside that epoch's window: two different reasons, and a reader can tell
neither from the document alone, since the chain says only that the rows in hand agree with each other. That is
why the rule is written against the history the client holds rather than as a judgement about the deployment,
and why a client with no history stays silent instead of guessing.

Two limits come with the rules. No clock is ordered against: a reader's clock can be set back, and a
deployment's `validFrom` values are its own choice of instant, so neither says which of two documents a client
may adopt. And no member orders two manifests inside one epoch, which is why a served document at the epoch
held that carries the held history forward is adopted: both state the same current epoch, and the document
carries nothing that says which the deployment wrote first. A client holding no document, because it never read
or because its read failed, has no floor to compare against and no history to extend, and adopts what arrives.

### 4.5 Attestation evidence

```text
GET /attestation                      -> 200 application/octet-stream, evidence document
GET /attestation?report_data=<64 hex> -> 200, document bound to that report data
                                      -> 400 if report_data is not 64 hex characters
```

The body is the platform's native evidence envelope, not JSON: on dStack deployments it is
the V1 msgpack structure carrying the hardware quote, the runtime event log and the app
configuration. `sha256` of the served bytes must equal the `att.d` of any receipt naming this
URL, so a client can confirm the document it verifies is the one that was signed. Evidence is
re-fetchable only while the gateway retains it, and the protocol carries no announcement of
that window; a signerd process keeps the most recent 256 documents on each evidence route and
drops the oldest first. A receipt whose evidence can no longer be fetched still verifies
cryptographically, but the client can no longer re-check the hardware claims and should treat
it as an archived proof.

### 4.6 Device evidence

A deployment whose receipts say `"snp+gpucc"` or `"tdx+gpucc"` serves the accelerator half
beside the platform document:

```text
GET /attestation/gpu?report_data=<64 hex> -> 200 application/octet-stream, device evidence
                                          -> 404 if the deployment makes no device claim
                                          -> 400 if report_data is missing or not 64 hex characters
```

A deployment answers the capability question first: one that makes no device claim returns 404
without reading the query, because no parameter could make the answer yes.

`report_data` is required here, where the platform route can serve a standing document without
it: an accelerator report is only worth fetching if it names the challenge of the receipt being
checked, and there is no general-purpose answer to fall back on. The body is the JSON array
`nvattest --collect` wrote, byte for byte, each element carrying one device's base64 `evidence`
(the SPDM request followed by its signed response) and `certificate` chain, so the same bytes
still work in NVIDIA's own tool. Serving them unaltered is also why a deployment answers with a
single device's array rather than merging several into a shape neither the vendor nor the
verification library recognizes.

The path is a convention rather than a published value: `att.url` names the platform document
and `att.d` commits to it alone. A client reaches the device route by joining this path to the
receipt's own challenge, which it recomputes, so the gateway never gets to point the client at
evidence for other work.

What the two documents jointly support is narrow, and worth stating exactly. A verified device
report proves a genuine confidential-computing GPU signed the challenge this receipt's arm
decides, `sha256(nce || req)` or `sha256(nce || enc.pk || keyId(enc.pk) || req)`; the platform quote
proves a genuine attesting VM served that same value. Neither signature covers the other's
bytes, and the NVIDIA report binds the device and its challenge but not the host it sits in, so
nothing here proves the two are the same machine. Only TDISP/TEE-IO device binding closes that
gap. Until a deployment can show it, a composite label means "a real CC GPU attested to this
request" and no more.

One stronger statement is available on TDX and structurally unavailable on SEV-SNP. A TDX
deployment can measure a boot-time GPU appraisal into its runtime event register, which the
platform quote then covers, so the quote itself says this VM booted with this appraised device.
SEV-SNP has no runtime event register, so on that platform the statement is not merely unserved,
it cannot be made. The ceiling on it is as important as the statement: a boot appraisal says the
device was present and appraised at boot, not that it served this request and not that it is still
attached. It is stronger than a device report answered beside the quote and weaker than TDISP/TEE-IO.

That difference is a property of the evidence a client received and the roots it pinned, not a
property of the deployment, so it belongs to a verification result rather than to `meas.tee`. A
kind per tier would describe the serving platform twice, cross the enum with every tier a verifier
might reach, cost a payload version for a judgement made on the far side of the wire, and make the
receipt assert something its signer cannot know, which is whether the client holds the anchors the
tier needs. No verifier in this repository reports a tier, so read every composite kind at the
weaker of the two strengths: this challenge was answered by a genuine confidential-computing GPU
and by a genuine VM, and the pairing of the two is the operator's claim.

### 4.7 Receipt authorization

The fetch in section 4.3 is not a public read. On a gateway that keeps a credential set the route
`GET /receipts/<id>` is granted to the `read` scope, so a request for it is admitted on the same
proof-of-possession or bearer terms as any other route, and one that names no usable credential is
turned away before the gateway looks at the id. The scope table and the fuller account of what each
route demands are in `docs/access-control.md`; this section records only what the fetch route itself
does with the id.

A credential with `read` still cannot read another credential's receipt. The gateway derives the
caller's own tag from the credential it just admitted and checks that tag against the first sixteen
characters of the id before it asks the store for anything. An id carrying a different tag, or one
too short to carry a tag at all, is refused at that check and the store is never read.

A refusal at the tag check is answered exactly as a request for an id this gateway never minted:
status 404 with the message `no receipt for id <id>`, the caller's id quoted back unchanged. The
compare does not fail early on the first differing character, and the two refusals share one text,
so the route discloses nothing about whether bytes exist for someone else. It answers whether this
caller's credential could have minted the id, not whether the id exists. What the tag prefix reveals
to a holder of the id, and what erasing the access log can and cannot undo around it, is treated in
`docs/access-control.md`.

#### When the signing seed retires

The namespace key is an HKDF over the Ed25519 seed this process signs receipts with, derived once at
start-up. A rotation hands the deployment a different seed, so the successor derives a different key, and
from that moment every credential of the file has a different tag. Every id minted under the retired seed
therefore carries a prefix this deployment can no longer reproduce for the credential that minted it: the
fetch route refuses it at the tag check, before the store is asked, and the record behind it is left
where it is.

Three things follow, and a holder of an old receipt needs all three stated.

- Which ids stop resolving: every id of the retired seed, for every credential, because one seed namespaces
  the whole deployment. There is no partial retirement available at this route, and no id of the retired seed
  resolves for any caller, including the credential that was given it.
- What the holder is told: the refusal above, status 404 and the message `no receipt for id <id>`, the words
  an id nobody ever minted earns. The route does not say that a rotation happened, that the bytes still
  exist, or that their prefix came from a key this process no longer holds, because each of those sentences
  would confirm something about an address the presenting credential cannot claim.
- What does not stop working: the receipt itself. A holder who kept the bytes verifies them without this
  deployment, against the key the manifest declares for the epoch they were signed in and inside the window
  that epoch opens (section 4.4), so a retired seed costs the handle and not the proof. That is the reading
  section 4.3 already asks of an id, "a handle rather than a proof", and the rotation is where it is paid.

A restart under the seed the deployment already had changes nothing: the namespace is a function of the
seed rather than of the process, so ids minted before a restart keep resolving. What re-namespaces is a
different seed, and the two versioned constants the derivation mixes in, `RECEIPT_NAMESPACE_SALT` and
`RECEIPT_NAMESPACE_INFO` in `gateway/src/access.ts`, carry the same consequence: changing either moves
every id to a fresh namespace, which is a retirement arriving without a key having been rotated. An
operator who needs a receipt to remain readable after a rotation takes the bytes before it, or takes the
chain's own digests and recomputes, and does not count on the id.

Nothing here makes a retired id resolve again, and that is deliberate: the alternative would be for a
successor to keep deriving the tags of a seed it gave up, which is the retention of a retired private
value the rotation was performed to end.

### 4.8 Weights manifest

A receipt's `wts` is the SHA-256 of the deployment's weights manifest. A deployment that holds one
serves the bytes that digest was taken over, addressed by the digest itself. On a signerd gateway the
path is `GET /v1/weights/<wts>`:

```text
GET /v1/weights/<wts>   -> 200 application/json, the exact manifest bytes
                        -> 400 if the path value is not 64 lowercase hex characters
                        -> 404 if this deployment holds no manifest under that digest
HEAD /v1/weights/<wts>  -> the same three answers, the same content type, and no bytes
```

The body is the exact reading the gateway hashed at start-up, not a rendering of the parsed document,
and the gateway does not read the file again to answer: an edit under a running process changes neither
the bytes this route serves nor the `wts` on receipts the process issued before it. A client checks
`sha256(body)` against the `wts` in the receipt it holds. That check is the whole of what the fetch adds,
and it needs nothing from the transport: bytes that hash to the signed digest are the document the
receipt names, whoever served them.

This is the one route a deployment answers without a credential. The digest is the address, so a client
holding a receipt and the deployment's URL needs nothing else, and every other route keeps the admission
`docs/access-control.md` states. A deployment with no manifest bytes behind its `wts` answers 404 at every
well-formed digest rather than invent a document, which is the state a mock deployment is in. The transport
registers a HEAD beside every GET and the route table read normalizes HEAD onto the GET's row, so a HEAD
at this path is admitted by the same row, asks no credential, declares the length of the body it does not
send, and carries no bytes.

The same bytes travel without a route. A handover directory can carry the manifest beside the receipts and
the deployment manifest it carries, and `ashaveri verify-handover` reads it there. The file comes in through
`--companion`, the option that already carries an export's originals, an amendment's pack and a provenance
ledger's shipped fixtures, and it is met by its own basename as those are; no name is asked of it, because
what the document states is a digest and not a filename. A receipt reading then hashes every companion it
was handed and compares each digest against the `wts` the payload carries, and a deployment manifest reading
does the same across `models[]` and names the model ids the bytes in the room answer for. Two states are
printed rather than acted on: a `wts` that no handed file digests to is stated as unanswered beside the files
that were handed and what each hashed to, and a handed file whose digest answers no model the document names
is disclosed rather than dropped. Neither moves an exit code, because the comparison is about which bytes a
caller set beside a document and a signature over that document is unchanged by them. Nothing on this path
fetches: no client of `@ashaveri/sdk` reads this route, and the check a handover runs is the same one a
caller runs for itself over bytes it already holds.

What the digest meeting a `wts` does not settle is the same on both arms. The manifest lists a digest per
weights file, and a reader holding the manifest opens none of those files, so the comparison states that one
reading's bytes hash to the digest the signature carries and says nothing about what a deployment mounted or
what a model loaded, which is the entrypoint check `enclave/README.md` states. It also cannot say that this
reading is the one the deployment still holds: a running gateway serves the bytes it hashed at start-up, and
a caller with no network has nothing to ask.

### 4.9 Model inventory record

A receipt names the model and weights digest one response was produced under, and the deployment
manifest declares which models the deployment serves and signs that declaration. Neither says what a
model is for, what risk category the deployment places it in, or when it was last reviewed, and an
audit dossier asks for those things beside the bound facts. The model inventory record states them
together and keeps the two kinds of statement apart. It is a JSON document a deployment writes beside
the receipts it speaks of, read and written by `parseModelInventory` and `modelInventoryBytes` in
`@ashaveri/receipt`, and it carries no signature: its trust arrives from whoever hands it over, the
same split the disclosure record states in section 3.3. The export container is what carries it as
evidence, the record's bytes riding an item's inline original under the export's own signature, and no
member of the export contract moves for it.

The layout, version 1, every member required, in this order:

| Member | What it states |
|---|---|
| `v` | The layout version, `1` |
| `prov` | Where the material came from: `live`, `captured` or `fixture`, the vocabulary [pack-v1.md](pack-v1.md) states. A fixture extract is labeled `fixture` |
| `at` | The assembly stamp, unix seconds: the extract's date |
| `scope` | What the extract covers, in the deployment's own words |
| `manifest` | `{ sha256, iss, ins }`: the sha256 of the exact deployment-manifest bytes the record designates, sealed or plain, beside the issuer and instance copied from it. Both identity fields are bound |
| `models` | A non-empty list, one entry per model the inventory states. The wire members are `id, wts, version, purpose, risk, reviews`, and the layout fixes which are bound and which are asserted: `id` and `wts` are copied from the manifest's `models[]` and checked against it; `version`, `purpose`, `risk` and `reviews` are the deployment's own statements, which nothing in the record proves. `reviews` is a non-empty list of `{ at, by }`, each `at` no later than the record's own `at`. One model named twice is refused |
| `pointers` | A non-empty list from the registry below, each a pointer for counsel rather than a conclusion |
| `limits` | The limits sentence below, verbatim. A record wording its own limits is refused |

The parsed record groups each model entry into `bound: { id, wts }` and
`asserted: { version, purpose, risk, reviews }`, so a reviewer holding only the record sees which
fields are which without weighing the layout's prose. The split is the layout's, not a label a writer
picks: the wire carries the six members flat, and the reader groups them by the rule above.

The pointers, each naming one provision an inventory extract may answer, cited as this repository's own
sources name them:

| `pointers` entry | The instrument it names |
|---|---|
| `osfi-e23-app-1` | OSFI E-23 (model risk management guideline), Appendix 1 |
| `mas-airg` | MAS AIRG (AI Risk Management guidelines) |
| `naic-3-3` | NAIC 3.3 (model bulletin / governance guidance) |
| `au-app-1-7-1-9` | Privacy Act 1988 (Cth), Schedule 1, APP 1.7-1.9 (as enacted by the Privacy and Other Legislation Amendment Act 2024, Schedule 1, Part 15, items 87-89) |

Whether a provision applies to a deployment, or was met by what it ran, is a judgment this layout does
not make, and the record's own language says so. A label outside the pointer registry is refused as
`MODEL_INVENTORY_UNKNOWN_POINTER`; every structural refusal is `MODEL_INVENTORY_BAD_DOCUMENT`, and a
version no layout reads is `MODEL_INVENTORY_UNSUPPORTED_VERSION`. The rows are in
[error-codes.md](error-codes.md).

The limits sentence every record states:

> This record is an inventory extract, not a legal determination. Its bound fields are copied from the
> deployment manifest it designates and are checked against that manifest when a reader is handed it;
> its asserted fields are the deployment's own statements, which nothing in this record proves. The
> pointers name provisions for counsel to weigh, not conclusions that a duty applies or was met. A
> record labeled fixture describes fixture material and no live deployment.

The verifying door is `verifyModelInventory`, which takes the designated manifest bytes beside the
record, hashes them against `manifest.sha256`, reads `iss`, `ins` and `models[]` out of the payload,
and refuses any bound field that disagrees as `MODEL_INVENTORY_BOUND_DISAGREES`. The manifest document
is read openly, as section 4.4 states it: the extraction reads the three positions the bound fields
turn on and leaves every other member alone, and a manifest those positions cannot be read out of is
`MODEL_INVENTORY_MANIFEST_UNREADABLE`. Bytes that are not the ones the record designates are
`MODEL_INVENTORY_MANIFEST_MISMATCH`. An optional `manifestPublicKey` authenticates the seal through
`verifySealedDeploymentManifest`; a designated key beside a plain manifest is
`MODEL_INVENTORY_MANIFEST_UNSEALED`, and the outcome states `sealed` and `authenticated` apart so a
reading that checked the digest but not the signature never reports an authentication it did not do.
A mutation of an asserted field is read; a mutation of a bound field is refused. That difference is
the split's witness, and the published vectors carry the pair.

The published vectors of the record, its refusals, the bound cases beside the manifests they
designate, and the export ride are `packages/fixtures/data/model-inventory-v1.json`, indexed in
[vectors.md](vectors.md). The fixture deployment is the one the published receipt family came from,
stated by the manifest row `paired-with-the-published-receipt-family`; the extract is labeled fixture
and describes no live deployment. The registry is closed at the four provisions above. The APP
pointer names the enacted subclauses: the corpus cut records them as enacted and not yet commenced,
commencing 10 December 2026 under the amending Act's section 2 table item 7, with item 89 applying
the amendment to decisions made after commencement. The published APP extract is a fixture row whose
scope states those periods, transcribed from the cut; the family's `appSource` block names the cut
and its archived sources with their measured digests. The periods are pointers for counsel, not
conclusions, and no consolidated text combining the enacted and in-force versions is assembled.

### 4.10 Hold record

A receipt attests one response, and the retention machinery retires and erases material on the periods
the deployment stated. Neither knows that an incident or a legal matter now asks for the material to
stay. The hold record states that instruction: who issued it and when, which window of record stamps it
covers, which credentials it names, why it was issued, and when it was released. It is a JSON document a
deployment writes beside the receipts it speaks of, read and written by `parseHoldRecord` and
`holdRecordBytes` in `@ashaveri/receipt`, and it carries no signature: its trust arrives from whoever
hands it over, the same split the disclosure record states in section 3.3 and the model inventory in
section 4.9. The export container is what carries it as evidence, the record's bytes riding an item's
inline original under the export's own signature, and no member of the export contract moves for it.

What the record does is suspend, never extend. The readers that consult it keep material past the
configured window while the hold is active, and the periods the deployment stated stay exactly as
stated: no member of this layout edits a retention policy, a configured window or an instruction
record, and the suspension is reported beside them rather than folded into them. A reader that consults
no hold behaves exactly as it did before, which is the limits sentence's own statement that the
suspension reaches only readers that consult it.

The layout, version 1, in this order. Every member is required except `credentials`, which a record may
leave off:

| Member | What it states |
|---|---|
| `v` | The layout version, `1` |
| `prov` | Where the material came from: `live`, `captured` or `fixture`, the vocabulary [pack-v1.md](pack-v1.md) states. A fixture hold is labeled `fixture` |
| `at` | The issue stamp, unix seconds: when the hold was issued |
| `by` | Who issued the hold, in the deployment's own words |
| `window` | `{ from, to }`: the window of record stamps the hold covers, `from` inclusive and `to` exclusive, a null `to` an open end. `to` is never before `from` |
| `credentials` | The credentials the hold names, a non-empty list of unique names. Absent, the hold covers every credential; an empty list is refused rather than read as absence |
| `reason` | Why the hold was issued, in the deployment's own words |
| `released` | When the hold was released, unix seconds, never before `at`; null while it is in force |
| `limits` | The limits sentence below, verbatim. A record wording its own limits is refused |

The authored text members (`by`, `reason`, and each credential name) are held to the printed-line class
this repository's text guards state: no character that ends, hides or reorders the row it is printed on, no
pad on either side, and no wider than the 400 units the layout holds. Every stamp is a whole number of
unix seconds no smaller than zero, read through the same strict JSON scanner the retention manifest and
the model inventory use, so a member named twice and a float wearing an integer are refused while the
characters are still distinguishable. The version is asked before any member is read.

The consultation rules are pure functions over a parsed record, so every reader that suspends answers
one rule rather than its own reading of the prose. `holdActiveAt(record, at)` asks whether the hold is
in force at an instant: from the issue stamp inclusive, until the release stamp exclusive, a null
release a hold still in force. `holdCoversStamp(record, iat, now)` asks whether a record stamped at
`iat` is under the hold at `now`: the hold is active at `now`, and the stamp falls in the window, `from`
inclusive and `to` exclusive, a null `to` an open end. The two instants are separate questions, so a
hold issued today can cover last month's receipts and a released hold covers nothing however wide its
window. `refuseErasureUnderHold(holds, credential, at)` is the erasure arm: an active hold that names
the credential, or names none and so covers every credential, refuses the erasure as
`HOLD_ERASURE_REFUSED` before any byte moves, and the detail names the credential and the hold's issue
stamp and author. The window is not consulted there, because an erasure takes all of a credential's
material at once and a hold naming that credential suspends the whole of it rather than a slice.

`verifyRedaction` is the redaction arm: handed the parsed holds beside the pack, it weighs each removed
record's own chain stamp with `holdCoversStamp(record, iat, manifest.at)`, at the instant the removal was
stated rather than at the reading, so a hold issued after the statement does not rewrite it and a hold
released after it still covers the removal stated while it was on. The window decides there and the
credential list does not, because a `PackItem` names an id and a stamp rather than a credential, so a hold
over one credential refuses removals of records belonging to another, which is over-refusal an operator can
hit rather than a silent permission. The consultation runs per removed record after the id is matched to a
record of that pack and before the survivor fold, so a held removal is answered by name and is never
reported as a chain mismatch.

A version no layout reads is `HOLD_RECORD_UNSUPPORTED_VERSION`; every structural refusal is
`HOLD_RECORD_BAD_DOCUMENT`; the erasure suspension is `HOLD_ERASURE_REFUSED`; the redaction refusal is
`HOLD_REDACTION_REFUSED`. The rows are in [error-codes.md](error-codes.md).

The published vectors of the record, its refusals and the answers the three shipped consultation doors give
the calls those rows state are `packages/fixtures/data/hold-v1.json`, indexed in [vectors.md](vectors.md).

The limits sentence every record states:

> This record is the deployment's own instruction to preserve, not a legal determination. It suspends
> erasure and expiry only in readers that consult it, and changes no period the deployment stated.
> Notification deadlines remain the deployment's own process obligations.

### 4.11 Incident preservation bundle

A hold record states an instruction to preserve, and the receipts attest the responses the hold covers.
Neither says which incident prompted the hold, how long the deployment undertakes to keep the material
past the incident, or which provision that undertaking is weighed against. The incident preservation
bundle states those things together and keeps the two kinds of statement apart, the same split the model
inventory draws in section 4.9. It is a JSON document a deployment writes beside the receipts and the
hold it speaks of, read and written by `parseIncidentBundle` and `incidentBundleBytes` in
`@ashaveri/receipt`, and it carries no signature: its trust arrives from whoever hands it over, the same
split the disclosure record states in section 3.3 and the hold record in section 4.10. The export
container is what carries it as evidence, the record's bytes riding an item's inline original under the
export's own signature, and no member of the export contract moves for it.

The layout, version 1, every member required, in this order:

| Member | What it states |
|---|---|
| `v` | The layout version, `1` |
| `prov` | Where the material came from: `live`, `captured` or `fixture`, the vocabulary [pack-v1.md](pack-v1.md) states. A fixture bundle is labeled `fixture` |
| `at` | The assembly stamp, unix seconds: the bundle's date |
| `incident` | `{ id, at, states }`: the incident the deployment states, its identity, its stamp no later than the bundle's own `at`, and its narrative. Asserted: the deployment's own statement, which nothing in the record proves |
| `hold` | `{ sha256, at, by }`: the sha256 of the exact hold-record bytes the record designates, beside the issue stamp and author copied from it. Both copied fields are bound |
| `window` | `{ from, to }`: the window of record stamps the hold covers, copied from the hold record's window, `from` inclusive and `to` exclusive, a null `to` an open end. Bound. `to` is never before `from` |
| `floor` | `{ days, preserveUntil, pointer }`: the preservation floor. `days` is a positive whole number the deployment states (asserted), few enough that its floor is a stamp the reader can state and few enough that the incident stamp beside them keeps their sum inside the range a stamp holds; `preserveUntil` is `incident.at + days * 86400`, recomputed by the reader rather than believed; `pointer` is one label from the registry below |
| `pointers` | A non-empty list from the registry below, each a pointer for counsel rather than a conclusion |
| `limits` | The limits sentence below, verbatim. A record wording its own limits is refused |

The copied hold fields (`hold.at`, `hold.by`, `window.from`, `window.to`) are bound: they are copied from
the hold record and checked against its bytes when a reader is handed them. The incident's identity,
stamp and narrative, and the floor `days` as a number, are asserted: they are the deployment's own word,
and nothing in the hold compares against them. The split is the layout's, not a label a writer picks. A
mutation of a bound field is refused; a mutation of an asserted field is read. That difference is the
split's witness.

The authored text members (`incident.id` and `incident.states`) are held to the printed-line class this
repository's own text guards state: no character that ends, hides or reorders the row it is printed on,
no pad on either side, and no wider than the 400 units the layout holds. The copied hold author carries
no ceiling on this side, for the reason the model inventory gives beside its own copied positions: a
narrowing here would refuse a bundle over a hold the deployment issued. Every stamp is a whole number of
unix seconds no smaller than zero, read through the same strict JSON scanner the hold record and the
model inventory use, so a member named twice and a float wearing an integer are refused while the
characters are still distinguishable. The version is asked before any member is read.

The preservation floor is a pointer for counsel, not a compliance claim. The layout door checks that
`days` is a positive whole number, that there are few enough of them for its floor to be a stamp the
reader states exactly, that the incident stamp plus those days land inside the range a stamp holds, and
that `preserveUntil` is that arithmetic, both figures being inside one record and the check reading no
external byte; it judges the number against no provision's period, ninety days or any other. The one
provision the layout enumerates, cited as this repository's own sources name it:

| `pointers` entry | The instrument it names |
|---|---|
| `gsa-552-239-7001-f-5` | GSA 552.239-7001 (f)(5) (Federal Acquisition Regulation; incident preservation, ninety days) |

Whether the provision applies to a deployment, or was met by what it preserved, is a judgment this layout
does not make, and the record's own language says so. The registry is closed at this one provision. The
floor number is the deployment's own statement and the pointer is counsel's to weigh; no corpus cut of
the instrument exists in this project, so the citation is prose only and carries no digest and no corpus
path.

The seventy-two-hour notification is a process obligation of the deployment, not a product claim. Nothing
in this layout states it, proves it, or carries a member for it: the closed member list above is the
witness, and the limits sentence says in the format's own words that the notification remains the
deployment's own process obligation, which nothing in this record states or proves.

A version no layout reads is `INCIDENT_BUNDLE_UNSUPPORTED_VERSION`; every structural refusal is
`INCIDENT_BUNDLE_BAD_DOCUMENT`; a pointer outside the registry is `INCIDENT_BUNDLE_UNKNOWN_POINTER`. The
rows are in [error-codes.md](error-codes.md).

The limits sentence every record states:

> The preservation floor is a pointer for counsel, not a compliance claim. The seventy-two-hour
> notification is a process obligation of the deployment, which nothing in this record states or proves.
> The asserted fields are the deployment's own.

The verifying door is `verifyIncidentBundle`, which takes the designated hold bytes beside the record,
hashes them against `hold.sha256`, reads the hold through `parseHoldRecord`, and refuses any copied field
that disagrees as `INCIDENT_BUNDLE_BOUND_DISAGREES`, naming the position and both values. Bytes that are
not the ones the record designates are `INCIDENT_BUNDLE_HOLD_MISMATCH`; a hold its own reader refuses,
for whatever reason it gives, is `INCIDENT_BUNDLE_HOLD_UNREADABLE`, that refusal carried in the detail.
The floor's arithmetic is not this door's question: `parseIncidentBundle` recomputes `preserveUntil` from
the incident stamp and the stated days and refuses a stamp that is not that arithmetic as
`INCIDENT_BUNDLE_BAD_DOCUMENT`, the record contradicting its own figures rather than a bound field
disagreeing with the hold, so a reader handed only the bundle is refused too. An asserted field is never
compared, because there is nothing in the hold to compare it to. The bundle verifies offline with its
floor stated: a reader holding the record and the hold it designates needs no network and no provision's
text to check the pair.

The published vectors of the record, its refusals, the verification cases beside the hold bytes they
designate, and the export ride are `packages/fixtures/data/incident-bundle-v1.json`, indexed in
[vectors.md](vectors.md).

### 4.12 Destruction receipt

A pack attests that the responses of one window are all of them. A redaction attests that a named record came
out of a closed pack. Neither says that anything is gone: a redaction states an excision from one document and
is silent about every other place those bytes sit. The question a destruction leaves behind is the second one,
and it has an answer only per copy. The destruction receipt states it: one object and one key this destruction
took, and one reach statement for each copy class the format enumerates. It is a COSE_Sign1 document over
canonical CBOR, read and written by `decodeDestructionReceipt`, `verifyDestructionReceipt` and
`signDestructionReceipt` in `@ashaveri/receipt`, sealed by the deployment's own key under content type
`ashaveri/destruction-receipt`, and defined by [destruction-receipt.cddl](../packages/receipt/destruction-receipt.cddl)
with the machine-readable twin
[schemas/destruction-receipt-v1.schema.json](../packages/receipt/schemas/destruction-receipt-v1.schema.json).

A reviewer holding only this document, the published format and the deployment's public key can
check the format and signature rules: the signature over the `Sig_structure`, the closed member
list, the two registries, the completeness of the reach list, the format's own reach limit, and the
fact that the statement was sealed by a key other than the one it names as destroyed. Nothing in
that list asks anything of this project.

The layout, version 1, every member required, in this order:

| Member | What it states |
|---|---|
| `v` | The layout version, `1`. Nothing has ever emitted this artifact in another shape, so a reader refuses every other number before it reads a member |
| `at` | The asserted instant of the destruction statement, in unix seconds no earlier than the epoch; not independently timed |
| `object` | sha256 over the exact bytes the destruction took, as they were handed over, tag and signature included |
| `kind` | Which document those bytes are, from the registry below. A digest names no document on its own |
| `key` | The destroyed key's kid: sha256 of its public key, as in protected header label 4. A semantic contract on the writer, not secret detection |
| `reach` | Exactly one entry per copy class, each `{ class, outcome }` with `outcome` `1` for reached and `2` for not-reached. A class named twice, a class outside the registry and an outcome outside the two are all malformed; a class with no entry is its own refusal |
| `states` | The writer's own sentence, between one and 2048 bytes, carrying no character of the printed-line class. Checked for shape and never for content |

The copy classes, closed at five, are where a copy of a deployment's material can sit:

| `class` | The copy it names | Reachable by this deployment |
|---|---|---|
| `store` | the deployment's own receipt store | yes |
| `pack` | sealed evidence packs the deployment holds | yes |
| `export` | export containers the deployment holds | yes |
| `backup` | backup media the deployment holds | yes |
| `handout` | a copy that left the deployment's hands, given to a customer or another party | no |

Every class carries a statement in every receipt, and `handout` may only ever be stated `not-reached`. Those
two rules are the artifact's honesty, and both are enforced rather than described: the reader refuses a receipt
that leaves a class unstated as `DESTRUCTION_RECEIPT_MISSING_COPY_CLASS`, because a receipt silent about
`backup` reads as a receipt that reached everything it named, and the reader refuses a reach claimed at
`handout` as `DESTRUCTION_RECEIPT_REACH_OVERREACH` while `signDestructionReceipt` refuses to produce one. A
deployment that holds a contractual route to a customer's copy still states `not-reached` there: this field
reports what the destruction reached, and a route is not a reach. An unknown class label is the opposite fault,
a member outside a closed registry, and answers `DESTRUCTION_RECEIPT_BAD_MANIFEST` with everything else the
shape refuses.

The document kinds are the content types this repository signs, so a kind is a name a reader can settle against
bytes rather than a caption a writer picked: `ashaveri/receipt`, `ashaveri/pack`, `ashaveri/export`,
`ashaveri/redaction` and `ashaveri/epoch-inventory`. A deployment manifest and an anchor provenance ledger are
absent because this container states the destruction of evidence about a run, and neither is that. Widening
either registry is a decision about the format and not a value a writer chooses.

The designation and the kind are checked together when a caller holds the bytes. `verifyDestructionReceipt`
recomputes `object` over exactly the bytes handed and refuses a difference as
`DESTRUCTION_RECEIPT_OBJECT_MISMATCH`, then reads the content type out of those bytes' own signed header and
refuses a difference from `kind` as `DESTRUCTION_RECEIPT_KIND_DISAGREES`. The object is optional: a retained
handout may supply the designated bytes while a store copy was destroyed. Possession does not falsify that
statement. `outcome.objectSha256` and `outcome.objectKind` are present only when bytes were handed; their
absence means those comparisons were not performed, not that all copies are gone.

The `object` and `key` fields must carry digests. Their 32-byte width also admits Ed25519 seeds and public
keys, so validation cannot establish the origin of those bytes. Closed maps reject undeclared members; they
do not detect secrets in permitted fields or text. Writers must honor the digest semantics and must not
supply secrets.

The format requires a distinct signer: `key` equal to the protected header's kid is refused as
`DESTRUCTION_RECEIPT_KEY_IS_SIGNER` by both `decodeDestructionReceipt` and `signDestructionReceipt`.
This rule is not proof of signing chronology. `at` is a signed assertion, not independent evidence of when
signing occurred, and the reader performs no cross-document timestamp ordering check. Neither a valid
signature nor signer separation establishes that the named key is now unusable.

A version no layout reads is `DESTRUCTION_RECEIPT_UNSUPPORTED_VERSION`; the encoding, the header and the
manifest refusals are `DESTRUCTION_RECEIPT_MALFORMED_CBOR`, `DESTRUCTION_RECEIPT_BAD_HEADER` and
`DESTRUCTION_RECEIPT_BAD_MANIFEST`; the key designation refusals are `DESTRUCTION_RECEIPT_UNKNOWN_KEY` and
`DESTRUCTION_RECEIPT_KID_MISMATCH`, and the signature itself answers the shared `INVALID_SIGNATURE`; the two
honesty refusals are `DESTRUCTION_RECEIPT_MISSING_COPY_CLASS` and `DESTRUCTION_RECEIPT_REACH_OVERREACH`; the
signer-separation refusal is `DESTRUCTION_RECEIPT_KEY_IS_SIGNER`; and the two answers about handed object bytes are
`DESTRUCTION_RECEIPT_OBJECT_MISMATCH` and `DESTRUCTION_RECEIPT_KIND_DISAGREES`. The rows are in
[error-codes.md](error-codes.md).

The published vectors of the receipt, its refusals and the verification cases, some beside the designated bytes
and some without, are `packages/fixtures/data/destruction-receipt-v1.json`, indexed in
[vectors.md](vectors.md).

What a verified destruction receipt does not establish is part of the format, and a reviewer is told the
boundary rather than left to infer it. It is not a claim that the material is unreachable anywhere: it states a
reach over the copy classes the format enumerates, which is a claim about the copies a deployment holds, and a
reader who wants completeness has to ask which copy classes exist for a given deployment, a question this
document answers by naming its own list and refusing to leave a member of it unstated rather than by asserting
that the list is everything. It is not a proof that the destroyed key is unusable. It is not a content hash a
reviewer can compare against plaintext: `object` hashes the whole signed document, so a reviewer holding that
file compares a file hash and learns nothing about what was inside it. And it is not a verdict about a duty, a
lawful basis, a request or a period: nothing in this layout states that an erasure was owed, that it was owed
to anyone, or that completing it satisfied anything. A reader with an accepted verification key can authenticate
a statement asserting an instant, the destruction of one object and one key, and a reach over five copy
classes, with one of them beyond reach by the format's own rule. Whether that settles anything is settled
outside this format by whoever holds the mapping and the question.

## 5. Verification algorithm

The deployment manifest of section 4.4 is read first, in whichever of its two shapes this deployment
serves it, and what a client may conclude from it is that section's table rather than anything below. The
steps are one receipt.

1. **Decode.** Parse the COSE_Sign1 tag, the 4-element array, and both protected header and
   payload. Reject anything malformed.
2. **Resolve the key, and the epoch it claims.** Take `kid` from the protected header. With a policy,
   the key must be pinned in the policy AND declared by the deployment manifest. Without a policy, the
   key must be declared by the manifest. Then hold that key to the receipt's own account of when it
   signed: `epk` and `iat` are inside the signature, so between them they say which key and which moment
   produced this receipt, and the manifest says which keys the deployment held in which epochs. A receipt
   naming a declared epoch verifies against the key that epoch's entry names and only with an `iat`
   inside the window that entry opens, so a superseded epoch still verifies against a key the deployment
   retained and a retained key signing fresh traffic does not. A manifest that declares no window states
   one epoch, its own `epk`, and attributes it to every key it lists. Three refusals stay apart, because
   three things went wrong: `MANIFEST_KEY_NOT_PINNED` when this client designated no such key or a
   different one, `MANIFEST_EPOCH_UNDECLARED` when this deployment claims no such epoch anywhere, and
   `MANIFEST_EPOCH_DISAGREES` when it claims the epoch and this receipt is neither that epoch's key nor
   stamped inside its window. Otherwise reject (unknown or swapped key).
3. **Verify the signature.** Ed25519 over the Sig_structure. Reject on failure.
4. **Check the nonce.** The payload `nce` must equal the nonce the client sent for this
   request. Reject otherwise (replay or cross-request substitution).
5. **Check freshness.** `iat` must be within the verifier's receipt window of the checking moment,
   and `att.ts` within its evidence window; both are compared as magnitudes, so a stamp hours in
   the future is refused exactly as one hours in the past is. The two windows measure different
   things: the receipt window bounds how long after issuance a receipt may be presented, and the
   evidence window bounds how old the attestation may be relative to when it was read, which on a
   per-request deployment is the whole duration of the request plus the presentation delay. That is
   why a client that pins a policy and sets neither number still checks a clock, and why the two
   defaults it gets are not equal: 300 seconds on `iat`, 900 on `att.ts`
   (`DEFAULT_MAX_RECEIPT_AGE_SECONDS` and `DEFAULT_MAX_EVIDENCE_AGE_SECONDS` in
   `packages/sdk/src/policy.ts`). A policy that names its own number replaces the default, and a
   policy that names `Number.POSITIVE_INFINITY` switches that one window off, which is the way to
   say so out loud when verifying an archived receipt. A verifier handed no policy at all, which is
   what `@ashaveri/receipt` gives an offline auditor working on last year's receipt, checks no
   clock: the format never assumes one. The checking moment a caller does hand is asked one question
   before either window runs: it has to be a whole number of Unix seconds inside the span these stamps
   are weighed in, so a caller who handed the milliseconds figure of the same instant is refused by
   name (`VERIFICATION_TIME_OUT_OF_RANGE`, in `docs/error-codes.md`) rather than being handed
   `STALE_RECEIPT` for a document that aged nothing.
6. **Check the request hash.** `req` must equal sha256 of the exact bytes the client sent.
7. **Check the response hash.** `res` must equal sha256 of the exact bytes the client
   received.
8. **Check the marked region.** Every payload this format states names a marking, so every receipt
   that reaches this step names one
   marking scheme and one digest of a region
   inside the response, so a reader holding those bytes extracts the region by the rule the label
   names, section 3.3, whose rows are executable in `extractMarkedRegion` in `@ashaveri/receipt`,
   and requires `sha256(region)` to equal `mk.d`. A region that fails to be exactly one answers
   `MARK_MISMATCH` either way: a `provenance-v1` response carrying the shape twice has no marked
   region, because a reader would have to choose which one the receipt meant, and so has one carrying
   it not at all. Under `sch: none` the region is the empty input, whose digest `mk.d` carries, and a
   response that does carry a marked region is refused over that receipt too. The other two failures
   keep their own codes: a mark deleted from bytes a reader stored moves `res` and stops at step 7,
   and `INVALID_SIGNATURE` stays the answer about a receipt that is not authentic. A reader handed no
   response bytes performs no marking check, because every payload this format states names a marking and
   the bytes `mk.d` is a digest of sit in the response rather than in the document.
9. **Check policy pins.** Issuer, instance, and measurement must each be pinned by the
   policy when the client pins that dimension.
10. **Verify the evidence the receipt commits to.** Strict mode only. The client asks the
   gateway for the attestation document whose report data equals the challenge this receipt
   states, which the document's own `enc` arm decides: `sha256(nce || req)` where the arm is
   `none`, which is also every version 1 document, and `sha256(nce || enc.pk || keyId(enc.pk) || req)`
   where the arm names a session key. `keyId` is the `sha256` of that public key, the same 32 bytes
   the document's protected header states as `kid` and a deployment manifest states as `epk`, so the
   sealed digest names the key in the form a reader already holds. The key and its identifier are read
   out of the payload the client has already verified, so a reader never folds a key its document does
   not name and no member has to state which ceremony ran. The binding says the machine that sealed the
   quote held that key at that moment; it does not say the key was generated inside that machine, and a
   passing check establishes no more than that. Both readings, and the refusals between them, are published as bytes in
   `packages/fixtures/data/challenge-v1.json`. It is a value the client recomputes rather than reads off the wire,
   then requires that `sha256(document)` equals `att.d`, that the platform signature chains to a pinned
   vendor root, that the document's platform agrees with `meas.tee`, and that the launch
   digest the hardware reports equals `meas.m`. A `tee` of `"software"` claims no hardware,
   so strict mode refuses it before the fetch. This is the receipt's only cross-protocol
   link: the receipt format specifies a digest commitment and nothing else, and the checks
   above belong to the evidence format that `@ashaveri/attest-core` parses. For a composite
   `"snp+gpucc"` or `"tdx+gpucc"` the client additionally fetches the device document from
   the route in section 4.6, using the same challenge it just recomputed, and requires at
   least one NVIDIA SPDM measurement report whose signature verifies under a chain anchored at
   a pinned NVIDIA device root and whose signed challenge equals that same value the arm decided.
   The shared challenge is the only link between the two documents:
   neither vendor's signature covers the other's bytes, so a client holding no device
   report has not verified the accelerator half of the label and must reject it.

   Where each root the verifiers in this repository ship was read from, on which day, and under
   which licence class its source published it, is one row each of the anchor provenance ledger,
   and [trust-anchors.md](trust-anchors.md) prints those rows. A client that pins its own roots
   under `policy.trustAnchors` answers for their provenance itself, since this format names a
   root by its bytes and nothing a signature over a receipt can say where those bytes came from.

Steps 6 and 7 are what make the receipt a statement about *this* exchange rather than a
generic artifact: a receipt whose hashes do not match the observed bytes is rejected even
when its signature is perfectly valid.

**The one order a reader checks, and what it cannot see.** The payload states when each item of
its response was stamped, and the array states the order the response put those items in. Chain order
is the array's order; stamp order is `t`. The two are two statements inside one signature, so a
receipt where a later item carries an earlier instant contradicts itself, and it is refused rather
than read in whichever order a reader reached for: `ITEM_STAMP_OUT_OF_ORDER`, at the point the payload
is read, which `decodeReceipt` reaches with no key at all and `verifyReceipt` reaches only after the
signature check it runs first. Two items stamped inside the same second are not that refusal
and never were: the stamps are whole seconds, two frames of one completion routinely fall inside one
of them, and a reader that demanded strictly increasing instants would refuse ordinary traffic. A `t`
above its own `iat` is not that refusal either, and it is the second thing this check cannot reach: an
order rule over a list has nothing outside the list to compare it against, so the bound that no item of a
response may be dated after the document attesting it is one a producer keeps, and a reader that wants it
enforced is the one that refuses for it. Where the source named by `sd` steps back inside a single
response, the producer keeps both rules by holding the stepped-back stamp at the instant the payload
states, which is why such a receipt can carry items dated at exactly `iat`: that equality is what the step
back leaves behind rather than a claim that the frames were handed over at the moment of signing, the
source and its declared bound travel in `sd` beside it, and the document claims no resolution finer than
the second it is written in. What
this check cannot reach is stated with it because it is inherent rather than waiting to be fixed: a
source standing uniformly away from the truth moves every stamp together, leaves the chain tidy, and
passes. A store that cannot see outside the clock it reads cannot bound its own error from inside a
document, which is why the version discloses the source and its declared bound beside the numbers
rather than instead of them: what a reader gets is the means to weigh a stamp, and not a promise that
nothing has to be weighed. A reader holding the response bytes can take the check further and compare
each `d` with the frame it recomputes by section 3.1; a reader handed the receipt alone cannot, and
nothing here pretends that it can.

### 5.1 Verification modes

The SDK exposes three levels:

| Mode | Behavior |
|---|---|
| `off` | No nonce of the client's own, no verification, receipts never fetched. It is not a claim about the wire: a proof-of-possession client still sends `x-ashaveri-nonce`, because the signing wrapper has to put a nonce under the signature and the gateway refuses a PoP request that carries none. |
| `receipt` | Nonce injected, receipt fetched and verified (steps 1 through 8, step 5 only for a caller that hands the verifier a window). Key resolution uses the deployment manifest. An unreceipted response returns a `null` receipt instead of failing. |
| `strict` | As `receipt`, plus a required policy (step 2 and 9 with pins, and step 5's two freshness windows, which run at the SDK's shipped defaults unless the policy names its own numbers), an unreceipted response is an error, and the evidence behind step 10 is fetched and verified. |

A body this client cannot name as bytes, which is what a `Request`, a stream, a form-data upload and a missing
body are, gives the wrapper nothing to hash: no nonce of the caller's can be signed over it, and no receipt's
`req` can be compared against it. A body handed over as text or as a byte buffer is not that case; both are
digested and both travel. `off` and `receipt` forward an undigestible request and state nothing about it, unless
the caller presents a proof-of-possession credential, whose signature is computed over the body and so answers
`AUTH_CONFIG` at either level. `strict`, the level that answers for the request as well as for the answer, refuses
it with `REQUEST_BODY_NOT_DIGESTIBLE` before anything goes on the wire.

`receipt` mode proves the response came from the deployment that controls the manifest's
keys. `strict` mode additionally freezes the deployment's identity: keys, issuer, instance,
and measurements cannot change without the client updating its policy.

Neither sentence is a claim that the manifest was the deployment's own, and that is what the seal of
section 4.4 answers. `AshaveriPolicy.manifestKeys` designates the keys whose wrappers this client will
believe, and it is a field of a policy built in code: the policy file format carries no such field, and a
document naming one is refused as an unknown key rather than read and dropped, because writing it out
would move the digest of every policy file already written and already cited by the verdicts that were
reached under it. So "out of band" has one concrete answer here for a manifest signing key, stated once:
`ashaveri verify-receipt --manifest-key <base64url>`, repeatable, designates the keys whose seal
authenticates the manifest file that run reads. It merges them into the policy the run enforces, writes
nothing anywhere, and its report carries each designated key beside the policy digest with a statement
that the digest covers none of them. A policy read from a file still designates no manifest key of its
own, so a run handed none reports the manifest it was given as unauthenticated and checks every receipt
against it exactly as before.

Which payload versions a call reads is none of these three choices to make. Section 6's
`acceptedVersions` is an option on `@ashaveri/receipt`'s own `verifyReceipt` and `decodeReceipt`, and
on the client path's `verifyCompletionReceipt` and `GatewaySession.verifyReceipted`, so an integrator
who names nothing gets the default set, which admits every version the package parses; a caller who
means to read fewer narrows that set, and `ashaveri verify-receipt --accept-version` carries the same
choice to the command edge.

#### What a streamed response holds, and when it is proven

A completion read from a socket arrives before any digest of it can exist, because `res` is a hash of the
whole body and section 3.1's line rule is what says where one item of that body ended. So text handed to
the caller during iteration is text this client has read and not yet proven: it stays provisional until
iteration ends and `receipt` settles, and under `strict` until `attestation` settles with it. A caller
that breaks out of iteration cancels the response, and both promises answer null, because nothing
complete was verified and a null is that statement rather than a silence.

The frames the client yields come off the same walk that issues the receipt's item digests, so the
client, the gateway and an offline reader of the same bytes name the same items. A body framed in
carriage returns, in line feeds, or in that pair together is one response to all three readers, and a
narrower split at the client is a refusal of bytes the receipt attests, which is the disagreement this
rule closes.

Two bounds are stated when the client is built and refused when a response passes them:
`streamLimits.maxBytes` on the bytes of the body, counted as each read arrives, and
`streamLimits.maxEvents` on the `data:` frames yielded. Both are required and neither has a shipped
default, since a bound nobody stated is no bound, and a client built without one is refused at
construction rather than streaming uncapped. Passing either raises `SdkError` code
`STREAM_LIMIT_EXCEEDED`, which [error-codes.md](error-codes.md) carries: it rejects the iterator and
settles both promises to the same refusal, so a refusal never leaves a caller holding an unsettled
verification, and the frames inside the bound are handed out before it lands.

A response's bytes are kept only where a digest of them is going to be taken over them. Under `off` the
client mints no nonce of its own and hashes nothing, and a response that arrives with no receipt header
names nothing to verify against, so in both cases the chunks are framed, handed out and dropped: what a
stream proving nothing retains is the one frame section 3.1 leaves an open line to, not the body it was
read after. A mode that does mean to verify keeps every byte inside its bound, because steps 1 through 8
recompute `res` over those bytes rather than over a count of them, and a body dropped as it was read
could be attested but not checked.

### 5.2 Record framing and chain recomputation

Everything above verifies one receipt at a time. A reader holding a pack, many receipts gathered
from one deployment over a span of time, has a second job: recompute, with no network and none of
this repository's code, the digest chain that binds those receipts to each other. This section
states the byte framing that recomputation rests on. The bytes are published as file images in
`packages/fixtures/data/chain-v1.json`, and `gateway/src/store.ts` writes them; where a sentence
here
and those two disagree, the vector file and the store are the authority, not this prose.

**The frame.** The store appends one record per receipt to a single file it names `receipts.log`
(`RECEIPT_STORE_FILE` in `gateway/src/store.ts`), concatenating the frames with nothing between them.
That file is the chain's only authority and every image below is a `receipts.log` image. A default store
keeps a second file beside it, `receipts.log.index` (`RECEIPT_SIDECAR_FILE` in the same module), holding
each record's position and digest with a checkpoint naming how much of the log it speaks for, so that an
opening reads the tail it has not seen instead of re-walking the bytes it has. Its header also names which
receipt kind the records under it are, because an entry states a payload's width and nothing about the
kind that width belongs to, and an index taken for records of the other kind would shave four bytes off
every receipt served from it. Since layout version 3 the same header states two more facts about the run
beneath it, each of which no entry carries a witness of on its own: the chain head those records chain
from, and the disclosure pair every one of them carries in its own payload, spelled as a name of no bytes
when the sealing found the run mixed two sources or held a payload this build's decoder does not open. A
served walk reads that pair off the header instead of opening each record to find it, which is why the
pair sits where the kind and the identity already sit; a run no single pair covers costs its walk the
per-record decode it paid before a header could state one, and nothing else. That second file is an
accelerator and nothing more: it is accepted only where it ties back to the log, which the opening checks
by reading the prefix's trim records from the log, weighing the head they state against the head the
header binds its run to, and hashing the record the checkpoint ends on as though
it were about to serve it, and it is discarded and rewritten from the log at any disagreement. It can be
declined outright by `sidecarIndex: false`, and no byte of it enters the framing below. An inspection of a
carried copy reports that second file without reading a figure out of it: its answer carries an `index`
member, stating `for-this-log` where the header declares the layout, the record kind and the number this
reading met the log under, `for-another-file` where it declares anything else, an index whose bytes
crossed unchanged from the volume that wrote it among them, `beside-no-log` where the copy holds that
index and no log at all, so there is neither a number to weigh nor a head to weigh a binding against, and
`absent` where the directory answered a listing of itself and named no such entry. Those four words state
a fact about naming and not a verdict on belief: the door that reads a checkpoint believes an index whose
stated head is the head these bytes recompute, whichever file the bytes sit in, so a copy that carried the
index and the chain with it keeps the witness its source earned. Where the binding matches no head the
reading reached there is no word at all: the inspection refuses with `STORE_SIDECAR_SEAL_UNMATCHED`,
naming the head the index binds to and the head this log states, and leaves the copy byte for byte as it
arrived, because an inspection writes nothing, re-derives the whole chain to answer at all, and has no
walk to fall back to. No figure beside that member is read from the index either way: an index
is accepted by a reader that can chain the blocks beneath its header and re-hash the record its checkpoint
ends on, and an inspection proves neither of those about records it does not serve. One
listing of the directory is what both absences are owed: where the log is the file that is missing, the same
listing that says so is the one the index answer reads, and a directory that answers no listing at all is
refused for both files rather than answered for either. A third file
beside the log, `receipts.log.owner` (`RECEIPT_OWNER_FILE` in the same module), is one process's claim on the
directory and carries no receipt byte. The claim is taken before the log is opened, because an opening prunes
what has aged out and pruning is writing, so a second process finds the directory held rather than finding a
log it has already moved: the refusal is `STORE_DIRECTORY_OWNED`, and it names the file it read and the holder
it found there, by process id and by host. Where a claim is present and states no holder this opening can
establish, the answer is `STORE_OWNER_UNCLEAR` rather than a takeover, because a claim overwritten on a guess
is the same fork the claim exists to keep out, and that code's row in [error-codes.md](error-codes.md)
enumerates what counts as no holder. A claim whose holder has exited on this host is taken over, with the
displaced claim left beside it as `receipts.log.owner.stale`. The claim is a name on the volume, not a handle
held open for the life of a process: a store puts its append handle and its read handles down once it goes
quiet, which is what keeps a rename over the path possible from outside the process, and while the store is
idle that name is the whole witness of who holds the directory. Every program that opens a receipt store
directory goes through this opening, so the sealing tool and the export tool run against a directory no
gateway is holding, or against a copy of one. An operator met by either refusal confirms that nothing is
serving the directory, then removes the named file, and the next opening claims it. No byte of the claim or of
the displaced claim enters the framing below.

**What one store costs to write, and what it costs to read.** These are one measurement of this module's
compiled store, `gateway/dist/store.js`, on one host, and they belong beside the durability and serving bounds
[configured-values.md](configured-values.md) states. The baseline is part of every number: one Windows host,
one Node 24 process, calls issued serially, nothing else on the volume, and frames of 191 bytes carrying a
48-character minted id and a 64-byte payload, which is a synthetic record rather than the signed document
sections 2 and 3 above lay out. The left column is the published tree `932cc83` and the right column is the
tree `83416d7`, both read through one harness, so the two columns answer one question. Neither column travels
with a later merge: a row states the cost of the build it names, and where a change moved what a call costs, the
row that moved is named beside it rather than left to be inferred. The three caller rows are the same append with
that many callers in flight inside that one process, and their medians and maxima are measured on those calls.

| Measure on this store | `932cc83` | `83416d7` |
|---|---|---|
| `append`, retention configured, 20,000 retained | 3.823 ms, 262 a second | 1.326 ms, 754 a second |
| `append`, retention configured, 100,200 retained | 18.67 ms, 54 a second | 1.947 ms, 514 a second |
| `store.range()` over 20,000 records, per record reached, and both these trees served every record they reached, so each cell prices the two together | 80.14 us | 5.11 us |
| `get()` with reads arriving in a run | 575.5 us | 104.7 us |
| `get()` isolated after an idle interval | 1,150.3 us | 1,179.6 us |
| `append`, one caller in flight | 488 a second, median 2.00 ms | 790 a second, median 1.26 ms |
| `append`, four callers in flight | 448 a second, median 8.77 ms | 3,007 a second, median 1.26 ms |
| `append`, thirty-two callers in flight | 423 a second, median 75.09 ms, max 101 ms | 18,867 a second, median 1.54 ms, max 2.81 ms |

The cost of an append no longer grows with the size of the retained set: the two `append` rows with a
retention configured are one call against a store holding 20,000 receipts and one against a store holding
100,200, and that pairing is where the sentence comes from. The gateway's ceiling at concurrency is now set by
what the volume can hold and by the walk over those bytes rather than by the write path, because the store's
queue answers a window of appends with one sync instead of answering each append with a sync of its own. `get()`
isolated after an idle interval is the one figure that did not move, because that call opens the file again: a
walk shares one handle across the reads arriving in a run and puts it down once they stop, so a lone read after
a quiet interval pays the opening it has always paid.

**What one served record costs.** The walk row above is counted on the filler frames its own baseline states, and
this build declines a record written that way: the walk reaches its payload, finds no document it can open, and
hands the caller a refusal naming the record instead of a claim beside it. That refusal arrived with `3e1042d`,
and neither tree the row above names carries it: the walk on `932cc83` and on `83416d7` handed back the filler
bytes it was given, so each of those two cells is the price of reaching a record and serving it together, and
neither is the price of reaching alone. Section 1 of [configured-values.md](configured-values.md) states that pairing
beside the same figure, and the range below is the reaching-only cost, counted on the tree that declines. On the compiled
store of `629a74c` that same walk over the same frames reads 12.01 to 18.14
us per record reached, and of the 20,000 records it reaches it serves none: every
one is answered `MALFORMED_CBOR`, the refusal this build files for a payload it cannot open. What one served
claim costs per record turns on which route the walk reads the record's disclosure pair from: 3.18 to 6.22 us
per record served where the sidecar header states the pair the sealing read off every record beneath it, and
43.51 to 58.63 us per record served through each record's own payload where this opening holds no such pair.
All three ranges are counted on the compiled store of `629a74c`, and none of them travels with a later merge,
for the reason the table above gives. A header stating none leads to that second route, and so does a resumed
header whose records past its checkpoint disclose a pair it does not name, an append that discloses a pair the
index does not state, and every record of a reading that declines the index. Their baseline is not the one
above: one Windows host, one Node 26 process at a time with no second runtime process live at either end of any
series or after any reading, one range walk in flight at a time, and 20,000 records in the volume each reading
walks. The two served ranges were taken on signed receipts of 686 bytes carrying a 48-character minted id, each
one the document section 3 lays out and each disclosing the same pair; the reached range was taken on frames of
191 bytes carrying that id width and a 64-byte payload, the synthetic record the baseline above states. Each
range is the narrowest and the widest reading kept in one pass of twenty readings on each of the two openings
its route covers, nineteen kept after the first of each is dropped as warm-up; a band is the spread of both
openings, and no shipped sentence names the opening an end came from. Even the least favourable pairing of the
two served routes, the cheapest payload reading against the dearest sealed reading, costs 7.0 times as much
for one record. No range above spans two routes, and none of them is a production figure. A run whose records
disclose more than one pair ends on the second route whatever its index said before the rotation, because a
header may only state what every record beneath it states.

A frame reads, field by field:

```text
len:u32 || kind:u8 || prev:32 || iat:u64 || idLen:u16 || id || payload || digest:32
```

`id` and `payload` have no fixed width, so the byte ranges below are those of one concrete record (the
first record of the `first-record` scenario, whose `id` is 48 bytes and whose `payload` is 64), counting
from the frame's own first byte. A reader who changes the id or the payload length moves only the last
three ranges, and moves them by the amount stated under the table:

| Field | Byte offset in one frame | Width |
|---|---|---|
| `len` | 0-3 | 4 |
| `kind` | 4-4 | 1 |
| `prev` | 5-36 | 32 |
| `iat` | 37-44 | 8 |
| `idLen` | 45-46 | 2 |
| `id` | 47-94 | 48 |
| `payload` | 95-158 | 64 |
| `digest` | 159-190 | 32 |

The offsets of the fixed fields are not free to move: each is the running sum of the widths of every
field ahead of it, so `kind` sits at byte 4, `prev` at 5, `iat` at 37 and `idLen` at 45 the moment the
widths are what they are. `id` starts at byte 47, one past `idLen`, and runs for `idLen` bytes;
`idLen` holds the byte length of `id`, not a character count. `payload` starts where `id` ends and runs
to the byte before the digest, and `digest` is always the frame's final 32 bytes. `len` counts from
`kind` through `digest` inclusive, which is the whole frame minus the 4 bytes of `len` itself, so a
reader locates the end of a record by adding `len` to the offset `len` starts at rather than by reading
the payload. Every integer in a frame (`len`, `kind`, `iat`, `idLen`, and the counters inside the two
payload layouts below) is unsigned and stored big-endian.

**Why the digest covers less than the frame.** `digest` is `sha256` over every byte between the length
prefix and the digest: `kind` through `payload`, bytes 4 through 158 of the record above, 155 bytes, or
`len` minus its own 32. It cannot cover the digest that is its own output, and it does not cover the
`len` prefix, because that prefix is a count of the bytes that follow it and would have to change
whenever they did. `len` and the digest input are therefore deliberately different spans: `len` runs
from `kind` to the last byte of `digest`, the digest is taken over `kind` to the last byte of `payload`,
and the 36-byte gap between the frame and the hashed input is the 4 length bytes plus the 32 digest
bytes. A reader who hashed the whole frame, length prefix and digest included, would recompute a value
no record carries and refuse a file the store wrote correctly.

**Kinds.** `kind` takes one of three values, and they decide how the rest of the frame reads:

| Record kind | Byte value |
|---|---|
| `receipt` | 0 |
| `trim` | 1 |
| `bounded` | 2 |

A receipt's `payload` is the signed receipt bytes, stored whole and opaque to the chain; nothing in a
record digest depends on what they hold. A `bounded` record's `payload` is the same receipt bytes with
one field in front of them, so a reader holding one record can say how long that record is kept without
asking the deployment:

```text
boundSeconds:u32 || receipt
```

within the bounded payload, counting from that payload's first byte:

| Field | Byte offset in the bounded payload | Width |
|---|---|---|
| `boundSeconds` | 0-3 | 4 |

`boundSeconds` is the period the record states, an unsigned whole number of seconds between 1 and
4294967295, and `receipt` runs from byte 4 of the payload to its last byte: the receipt itself, stored
whole and opaque exactly as in a kind 0 record. A store refuses to open with a period at or above its own
durability window, because that window is what retires the record, so the file drops the record no later
than the instant its own period says it should still be kept and a bound stated that way could never be
seen to bind; and the period is a statement the record carries about the deployment that wrote it, not a
rule the store acts on, because retirement drops a prefix at the durability bound and reads no period off a
record. Which records a deployment writes as `bounded`, and which as `receipt`, is its own configuration,
which a `signerd` run states with `--receipts-record-kind`, and `DEFAULT_RECEIPT_RECORD_KIND` in
[configured-values.md](configured-values.md) names the kind a deployment that named none writes. A trim is
the record the store writes at the very front of the file when retention reclaims a retired prefix. It
carries no receipt, so its `id` is empty, and its payload is a second fixed layout:

```text
seam:32 || byAge:u32 || byCount:u32 || maxAgeSeconds:u32 || maxCount:u32
```

within the trim payload, counting from that payload's first byte:

| Field | Byte offset in the trim payload | Width |
|---|---|---|
| `seam` | 0-31 | 32 |
| `byAge` | 32-35 | 4 |
| `byCount` | 36-39 | 4 |
| `maxAgeSeconds` | 40-43 | 4 |
| `maxCount` | 44-47 | 4 |

A bound of zero in a trim states that no such bound was configured, which a reader has to tell apart
from a bound of one. A store refuses to open on a configured bound wider than these four bytes carry,
4294967295 at the widest, rather than filing the ceiling in its place, so a reader never meets a bound an
operator never set. What that refusal does not reach is `byAge` and `byCount`: those state what one
compaction reclaimed, and a compaction of more receipts than the field carries would file the ceiling.
Totals across trims are summed by a reader rather than written through this field, so they are not
narrowed by its width. A trim is not a link in the receipt chain: it precedes every receipt in the file
and nowhere else, and a reader folding one into a recomputation as if it were a receipt has misread the
frame, not found a broken chain.

**One kind of receipt record per log.** The two receipt kinds put the receipt at different places in the
same frame: a `bounded` record's receipt begins four bytes behind where a `receipt` record's begins, and
those four bytes are inside the digest the chain folds. One file holding both therefore has no single
reading: which offset a record's receipt sits at, and how long that record says it is kept, would depend
on which record a reader picked up. So a store's log holds receipt records of one kind, chosen when the
store opens and stated in every record it appends, and a reading that meets a receipt record of the other
kind refuses with `STORE_RECEIPT_KIND_MISMATCH`: an opening under the kind it writes, an inspection of a
carried copy under the kind its caller named, since a copy's reader files no record. The message names that
record's id and the byte its frame
starts at, which is where the disagreement first shows. The kind is settled before the predecessor link
is checked, because a record of the kind this reading was not made under has no predecessor anything can
interpret, and an operator told the file is broken would hunt for an edit that never happened. A `trim`
is not one of the two receipt kinds and never makes a mixture, and no rule about kinds turns on the
order a scan met its records: a store reading a run of trims ahead of its receipts is reading one kind of
receipt record, because a trim is this store's own bookkeeping about a prefix it retired and it addresses
no receipt. A `kind` byte outside the three values above is refused the same way, since nothing in this
layout states what such a record's payload holds. A record's own digest is read before its kind, so a
kind byte edited into a record stops at that record's digest, and an unreadable kind is
refused only where the frame tells the truth about itself.

**Walking from an anchor to a head.** Recomputation runs forward, from an anchor to a head, and the
per-record digest is what makes each step checkable:

- The anchor is the digest the oldest receipt the reader was given was chained from, and that receipt
  names it in its own `prev`. In a file nothing has retired, the anchor is thirty-two zero bytes,
  because the head of an empty chain has no predecessor; after a retirement, the anchor is the `seam`
  the trim record carries (`anchor` in `gateway/src/store.ts`).
- Each later receipt names, in `prev`, the digest of the receipt before it. The reader recomputes a
  receipt's digest over the input above and checks that the next receipt's `prev` equals it.
- The walk ends at the head, the digest of the last receipt in the chain.

Both endpoints come from the deployment, not from the bytes in the reader's hands, and the reader takes
them from the signed pack manifest, which carries both the anchor and the head. That signature is what
gives the walk its meaning. A chain that recomputes cleanly from the anchor it was given to the head it
was given shows that the receipts inside the pack were not reordered, edited, or lifted from the middle,
but it says that only against a head the reader has no cause to doubt, and the reader's only cause to
doubt or to believe that head is the manifest that states it. Publishing the head is what makes deletion
detectable, in the store's own words (`head()` in `gateway/src/store.ts`); the chain on its own says
nothing about a run of receipts the reader was never handed.

**What this repository reads of a pack.** `packages/receipt/src/pack.ts` runs this recomputation over the
container `packages/receipt/pack.cddl` describes. It refuses a document whose protected header does not carry
`ashaveri/pack` before any key is consulted, decodes every map the manifest declares member by member where no
floating-point number may appear, in a value and in a key alike, bounds every item's stamp by the half-open
span, walks the `prev` links from the signed anchor to the signed head and counts what that walk reached against
the array it was handed, and verifies each item's receipt as a receipt, under the key that item's own header
names and with its chained stamp equal to the `iat` the receipt attests. The same structural parse weighs the
`attached` material against the `custody` references those sealed receipts name, which is the half a reader of a pack cannot settle
anywhere else: each entry's digest is recomputed from the bytes beside it, the two ceilings the format takes from
its own contents are enforced before any hashing, and the arm and the references have to speak of one set of material,
so an entry misstating its own bytes, one digest attached at two positions, an entry no held slot names and a slot
no entry hashes to are each refused with the position that contradicted the other. A slot stating an absence names
no digest and owes no bytes, so a pack attaching nothing beside receipts that took nothing in is whole, and
`signPack` runs this same parse before it signs, which is why none of those four shapes is a document a deployment
seals by accident. The keys arrive from the caller in either of the two shapes the receipt verifier
already takes: a single pinned key answers the envelope and every
receipt inside the container, and a resolver is asked once for each kid the documents name, so the envelope can
verify under the epoch that signs it while a receipt from before a rotation verifies under the epoch that signed
it. What that changes is one thing, and it is worth saying which: a pack whose span crosses a key rotation is
verifiable by a caller that hands over the keys the deployment's manifest retains in `keys[]`, which for each kid
means what section 5's step 2 already requires of a receipt's key, pinned in the policy AND declared by the
deployment manifest. It authenticates no key. The reader verifies under whatever it was given for a kid and says
nothing about whether that key is the deployment's own, and a caller that retained only the current epoch is
told which item it could not reach rather than having a key guessed for it. Two of its answers are kept apart
because they establish different things: the run the walk reached, and the window the manifest says it was
assembled to answer for. Whether that run is the period a reader asked for is decided by comparing the span with
what they wanted, which is the reader's step and not this one, and the same is true of a deletion, which shows
itself only against a head held from before the handover. A third field, `outcome.ordering`, is the two orders a
pack holds compared with each other: the walk follows the `prev` links, an item's `iat` is the stamp that record
was chained under, and a store chains under whatever stamp it was handed, so a deployment that corrected its
clock signs an honest pack whose stamps run backwards. One entry is reported per step where a successor carries
a stamp earlier than its own, in chain order, and each carries the kind `stamp-runs-backwards` beside the two
ids and the two stamps of that step. That kind is the whole of this field's vocabulary: `PackOrderingFindingKind`
is a closed union of exactly that one string, a second kind would be a second way the two orders can part rather
than a new place to put a finding, and `packages/receipt/test/pack-encoder.test.ts` holds the union and the list
against each other in both directions. The field is reported and never refused, because a refusal here would
reject lawful output on a ground no rule of this format states. It is a finding on a verdict and not a code, so
it asks for no row in [error-codes.md](error-codes.md), which tabulates what this workspace raises and raises
nothing about the two orders of a pack. The same module writes these bytes as well as reading them, and its
`signPack` will not sign a manifest its own reader refuses: it runs the structural parse and then this same
walk, from the signed anchor to the signed head and over every item the manifest carries, so a window whose
records are not contiguous in chain order, a fork at one predecessor and a record parked outside the run are
refused where the bytes are made, under `PACK_CHAIN_BROKEN` and `PACK_ITEM_UNREACHED`, rather than after a
signature has made the document unalterable. Which receipts a span holds is still decided outside this
repository, so a pack arrives from the deployment and this reader reports on it as handed over.

A reader follows the `prev` links to order the walk, not the offsets in the file, because retention
retires prefixes and a compaction rewrites the front of the file without changing any surviving
record's digest. Which receipts a pack holds is a separate question from which the chain links: the
store serves every receipt whose `iat` is at or after a `from` stamp and strictly before a `to` stamp,
so a pack's interval is half-open and its end is excluded: a receipt issued at exactly the end stamp
belongs to the next pack, not this one (`servedBatches` in `gateway/src/store.ts`).

**The window's bound, and whether its end is included.** The age a store retires by is a deployment's own
number, and `--receipts-days` is the flag that states it. What this repository ships as the fallback when
the operator named nothing is `MINIMUM_RETENTION_SECONDS`, which is 184 days, six months rounded up to
whole days (`gateway/src/store.ts`): a rounding of a stated default, and not a minimum any run enforces,
because the six months it rounds up from yields to applicable Union or national law, which moves what a
deployment owes in either direction. What the code does refuse is a configured window shorter than the
period this same deployment stated for itself in its instruction record, and that refusal names the flag
to raise rather than a period anyone owes. The bound is inclusive at its
older edge: a receipt is retained while its `iat` is at or after `now - maxAgeSeconds`, so one stamped
exactly at the cutoff is still kept. A count cap and the half-open pack interval above are different
bounds answered elsewhere, and neither is what this flag moves.

**What a partial tail means.** A record whose bytes run past the end of the file, fewer than `len`
after the length prefix, is not a broken chain but an append that never finished: the writer was
interrupted before the record's last byte arrived, and that record can never verify because its bytes
were never all there. A reader takes it back off the file and opens the rest. Nothing can sit behind it,
because nothing was ever written there. The head the reader reports afterward is the digest of the last
complete record, and the next receipt chains onto that head as though the cut had cost only the
unfinished record (the walk's stop in `gateway/src/store.ts`, and the `partial-tail-repair` tail in
`chain-v1.json`). A short read behind a length that does not lie about its own size is the different
case: that is a refusal, not a short file, and it is the one finding of
`STORE_INDEX_DISAGREES` where the file ends inside a span the store's own indexing claimed.

**The refusals a reader reproduces.** Two refusals come off the bytes, and each names the byte offset it
stopped at (`StoreErrorCode` in `gateway/src/store.ts`). A chain that cannot be read raises
`STORE_CHAIN_BROKEN`. Four images in `chain-v1.json` show four distinct ways that happens, and a reader is
expected to reproduce all four:

- `tampered-record-byte`: one bit flipped inside a receipt's payload. The frame still states its own
  length and names the right predecessor; only its digest over its own bytes stops matching, and that
  is what a reader checks.
- `deleted-first-record`: the first of two records lifted out. What remains is whole by its own digest
  and is still refused, because its predecessor slot names a record the reader was never shown.
- `trim-after-a-receipt`: a trim written behind a receipt, describing a hole in the middle of a chain as
  if it were intended, refused on that alone.
- `frame-length-too-short`: a `len` claiming fewer bytes than the header needs, so the reader stops at
  the size and never reaches the digest.

A log holding a receipt record of the kind the reading was not made under raises the second of the two codes,
`STORE_RECEIPT_KIND_MISMATCH`, and names the record's id beside its byte, because the mixture is a fact
about one record and an operator has to be told which one the file does not run. Two images in
`chain-v1.json` show the two ways a reading can disagree with a file, one row stating the receipt kind its opening
writes and the other stating none, so the refusal is the file's answer rather than a configuration's:
`bounded-record-in-a-receipt-log` is an unbounded file with one bounded record
appended behind it, refused for that appended record, and `receipt-log-opened-as-bounded` is a published
unbounded file, byte for byte as the store that wrote it left it, read by an opening configured for the
bounded kind and refused at its first record. The first is two files' bytes concatenated, so the record it
names also carries a `prev` slot pointing at a chain it is not part of: the kind is answered first, and a
reader that checked the predecessor link first would report a broken chain for a file nothing edited. The
second states that the refusal is about the reading rather than the bytes, because nothing in it was
touched.

### 5.3 Retention manifest layout

Section 5.2 states the bytes a store writes, and the pack it describes carries the two endpoints a reader
walks between. A third artifact answers a question neither of them can: how long a deployment has
actually held what it still retains, and what it let go of on the way. This section states that
document's layout field by field. The normative statement of it is
[`packages/receipt/schemas/retention-v1.schema.json`](../packages/receipt/schemas/retention-v1.schema.json),
and `packages/fixtures/test/retention-doc.test.ts` reads the table below out of this document and holds
every member name, type and required-ness against that file in both directions. Where a sentence here and
that schema disagree, the schema is the authority and this prose is wrong.

The identity that schema answers to carries its version, `https://ashaveri.com/schemas/retention-v1.json`,
and the receipt and pack twins beside it now do the same. An identity that names no version has to mean two
documents the moment a second one is defined, which is the state the retention family is in: it carries a
`v: 1` and a `v: 2` document with real bytes behind both, and a reader refuses a version its own set does
not name. The receipt family is one document, section 6's `v: 1`, and its identity names that, as the pack
family is one document at [`pack.cddl`](../packages/receipt/pack.cddl)'s own `v: 1`.
`packages/fixtures/test/schema-identity.test.ts` holds every published schema to that rule, in both
directories, so the convention is a checked property of the tree rather than a habit this sentence asks a
reader to trust.

The generator that fills these fields is not part of this repository, and nothing in this repository's shipped
deployment path writes the document: a gateway that closes a window hands the store's state to a tool on the paid
side, and that tool is not here. What is here is the reader and the writer of these bytes,
`packages/receipt/src/retention.ts`, which reads this layout and the version after it alike, publishes the member
lists the two layouts close, and refuses at the point of writing a manifest its own reader would refuse. The
layout is published anyway because the check a reader owes is public even when the program that produced the
bytes is not, and because a shape that lives only in a writer cannot be recomputed by somebody handed the
output. One consequence is worth stating before any field: this manifest carries no signature. A receipt and a
pack are both `COSE_Sign1` over the bytes they attest, and a retention manifest is a JSON file a deployment
writes about its own store, so every value in it is the deployment's say-so until a reader recomputes it against
something signed. What signs it is the epoch inventory: `packages/receipt/epoch-inventory.cddl` names this file's
location in the run and carries sha256 over its bytes as `packs[].retentionSha256`, inside that inventory's own
signature, which is why a manifest handed over on its own is a report and a manifest handed over beside the
inventory that seals it is evidence. The pack format itself carries neither this document nor a digest of it, and
the reason the block below repeats the chain endpoints rather than deferring to a pack is the same fact. The
writer serializes the document with two-space indentation, a trailing newline, and its members in the order the
table lists them, so the same store state produces the same bytes twice, which matters because those bytes are
what gets hashed; a JSON Schema states no member order, which is the only reason the order below is this
section's to carry.

| Member | Type | Required | What it states |
|---|---|---|---|
| `v` | `1` | yes | Format version, one constant rather than a discriminant. A reader refuses a version it does not know. |
| `at` | `integer` | yes | Unix seconds, the instant generation began, stamped before the store is read so a slow store cannot date the window later than it was. |
| `policy` | `object` | yes | The bounds the deployment asked the store to enforce, as intention. |
| `policy.maxAgeSeconds` | `integer` | no | A receipt is served while its stamp is at or after `at` less this. Absent means no age bound; zero is a bound that keeps almost nothing. |
| `policy.maxCount` | `integer` | no | How many receipts are served. Absent means no count bound. |
| `retained` | `object` | yes | What the store holds right now, copied from the store itself. |
| `retained.from` | `integer` | yes | Unix seconds, inclusive: the oldest stamp still held, and zero with a count of zero for an empty store. |
| `retained.to` | `integer` | yes | Unix seconds, inclusive: the newest stamp still held. Both edges are inclusive, which is not the half-open interval a pack answers for. |
| `retained.count` | `integer` | yes | How many receipts sit between them. The member that decides whether `from` means anything. |
| `retired` | `object` | yes | What left, in total and event by event. |
| `retired.byAge` | `integer` | yes | Receipts retired for falling past the age bound, including any dropped since the last compaction wrote. |
| `retired.byCount` | `integer` | yes | Receipts retired because the count bound evicted them, on the same basis. |
| `retired.trims` | `array` | yes | One entry per compaction, oldest first. Empty means nothing has been compacted, which is not the same as nothing having been retired. |
| `retired.trims[*].at` | `integer` | yes | Unix seconds, the stamp that compaction wrote. |
| `retired.trims[*].byAge` | `integer` | yes | How many it removed for age. |
| `retired.trims[*].byCount` | `integer` | yes | How many it removed for count. |
| `retired.trims[*].under` | `object` | yes | The bounds in force then, read off that trim record's own payload rather than out of memory. |
| `retired.trims[*].under.maxAgeSeconds` | `integer` | no | The age bound at that moment, absent if none was configured. |
| `retired.trims[*].under.maxCount` | `integer` | no | The count bound at that moment, absent if none was configured. |
| `chain` | `object` | yes | The two endpoints a reader walks between, stated here as the store reports them. |
| `chain.anchor` | `string` | yes | Sixty-four lowercase hex characters: the digest the oldest retained receipt was chained from. |
| `chain.head` | `string` | yes | Sixty-four lowercase hex characters: the digest of the last receipt in the chain. |
| `duty` | `object` | yes | The article the manifest is written against, the period taken from it, the time held, and the comparison. |
| `duty.article` | `string` | yes | Which obligation: `19(1)`, `19(2)` or `26(6)`. |
| `duty.requiredSeconds` | `integer` | yes | Seconds the deployment takes that article to require, never below one. |
| `duty.heldSeconds` | `integer` | yes | Seconds from the stamp of the oldest surviving record to `at`, or zero for a store holding nothing. This is a span between two ends, not a record that every receipt across the period was held. |
| `duty.met` | `boolean` | yes | Whether that span is at least `requiredSeconds`, computed by the writer. The comparison is arithmetic over two stated integers and does not prove continuous retention; the retention assessment answers that question. |

Every block is closed, in the same sense and for the same reason section 6 states for a payload: a member
`v: 1` does not define makes the document malformed rather than a document read with that member dropped,
and it reaches the two policy blocks, the window, the retirement history, each trim event, the chain and
the duty alike.

**Two bounds, written two ways.** `policy` and `retired.trims[*].under` share one shape, and its two
members are optional there because absence is the statement "no such bound was configured". That is the
opposite of the same two bounds inside a trim record's payload, whose byte layout section 5.2 publishes,
where an unconfigured bound is written as zero. A reader moving between the two media has to convert that
one thing and nothing else, and a `maxAgeSeconds` of zero in this JSON is a cap of zero rather than a
missing configuration.

**What the window can and cannot say.** `retained` is the survivor set, so it says nothing about why
anything is missing from it, which is what `retired` is for. The two totals there can exceed the sum of the
events beside them, because a store counts a retirement as it drops records and writes a trim only when it
reclaims the space, so an empty `trims` array beside a nonzero total is a whole statement about a
deployment that has shed receipts without yet compacting its file. An empty store reports the zero window,
`from` and `to` and `count` all zero, and `heldSeconds` is zero for it rather than the distance from the
epoch, because a deployment that has never issued a receipt has not kept one for six months, it has kept
nothing.

**The two endpoints, and why they are repeated here.** A pack carries an anchor and a head inside its
signature, and this manifest names the same two values again from the same store. It does not defer to a
pack, because there is nothing to defer to: the published pack manifest names nine members, `v`, `at`, `prov`,
`span`, `chain`, `duty`, `items`, `custody` and `attached`, and none of them is this document or a digest of it, so a reader
holding a pack has no endpoint to inherit. Repeating them is also what the artifact's own bytes do, and a
layout that referred a reader elsewhere to find them would be publishing a shape nothing produces. Where
both artifacts describe one store at one instant the pairs have to agree, and a pair here that disagrees
with a signed pack is evidence about the manifest rather than about the chain, because one is inside a
signature and the other is not. A later version of either format may drop the block here in favour of a
pack that names the file it authenticates; until one does, this artifact states the endpoints itself.

**The duty, and the three labels.** `duty.article` names which obligation the manifest answers: `19(1)`
requires a provider to keep the logs a high-risk system generates, `19(2)` and `26(6)` maintain those logs
as part of the documentation a financial institution keeps under applicable Union financial-services law
instead, where the period is longer and is not this repository's to name. The three labels are the closed set
the shipped writer admits, which is why they are enumerated in the schema;
`packages/receipt/schemas/pack-v1.schema.json` deliberately leaves its own duty label a plain string
because the registry is a reader's question rather than that format's, so the two artifacts take opposite
stances on that one question and neither is a mistake.

**Why no period is enforced here.** `duty.requiredSeconds` is bounded by nothing but being a positive
integer. Article 19(1) asks for a period appropriate to the
intended purpose of the system, of at least six months, and it yields to applicable Union or national law,
in particular in Union law on the protection of personal data, which can move what a deployment owes in
either direction. A layout that refused a manifest whose period sat below six months would overrule a
lawful reading with a number this repository owns, which is the same error as printing a duty the customer is
not under, pointed the other way. For a routed article the number is the deployment's own to supply and
nothing here can check it. What this repository does hold itself out as publishing is a default of its own:
`MINIMUM_RETENTION_SECONDS` in `gateway/src/store.ts` is 15897600 seconds, 184 days, six months rounded up
to whole days so a window configured with it is never shorter than the floor it answers to. That is a
configuration a deployment may raise or replace, not a bound a manifest can be malformed by, and a test
compares the number written in this section against the constant that decides it rather than leaving this
sentence to vouch for itself.

**What a valid manifest does not establish.** `duty.met` is the comparison of two integers printed beside
them, and a reader with the file can recompute it in one step, which is the only reason it may be stated.
It is not a finding that a duty was discharged. Whether a per-request receipt is a log the named article
requires turns on the system and the actor, and no member here settles either; where the article is routed,
the period is a claim about a body of law this repository does not interpret. The pack format leaves its
equivalent conclusion out for exactly that reason, so the two artifacts differ on whether to state it, and
a reader should take `met` as arithmetic and the four integers behind it as the evidence.

Neither `heldSeconds` nor `met` establishes continuous retention. The span is measured from the oldest
record that survived to the manifest's stamp, so a store that lost every later record, or lost a stretch in
the middle and kept a newer tail, reports the same figure as a store that held the whole run without
interruption. The question the subtraction cannot answer, whether the declared period was continuously
covered, is the retention assessment's: `assessRetention` in `@ashaveri/sdk` reads a public document of
declared scope, intake sequence runs and acknowledgments, customer-held checkpoint receipts, and explicit
gaps, duplicates, rollbacks and suffix loss. Its schema is
[`packages/sdk/schemas/retention-assessment-v1.schema.json`](../packages/sdk/schemas/retention-assessment-v1.schema.json)
and its vectors are the Retention assessment suite in [vectors.md](vectors.md). A span-only input answers
`indeterminate` there, never `met`.

**How the assessment is written, not only read.** `produceRetentionAssessment` in `@ashaveri/sdk` is the writing
half of the same public shape. It takes a structured evidence argument, fills `scope` and `coverage` from it,
and leaves the `assessment` block as the deployment's own claim rather than computing an outcome of its own. It
then runs `assessRetention` over the canonical bytes it wrote and hands them back only if that reader takes
them, so a writer cannot state `met` for evidence its reader reads as `indeterminate`: such a claim is refused
at the producer under `RETENTION_ASSESSMENT_DISAGREES` instead of shipped for a later reader to trip over. The
expected head travels through verbatim with its pinner from `EXPECTED_HEAD_PINNERS`; where a caller supplies a
pin the document states it, and where none is supplied the document states `none` with the reason it was given,
never a field the producer quietly filled. That pin is what closes the stale-replay question inside the
produced document, against a head a party other than the subject pinned, rather than at any surface that reads
a store and names no endpoint.

**The rules between members that no keyword reaches.** These are stated here because the layout cannot hold
them: `heldSeconds` is the distance from the stamp of the oldest surviving record to `at`, or zero when
`count` is zero; `met` is the comparison of that span with `requiredSeconds`; every trim event's `at` is no
later than the manifest's `at`; and `retained.from` is at or after the older edge implied by whatever
`maxAgeSeconds` was in force, which a reader can only check event by event because the bounds move. The
first two are arithmetic and nothing more: the span is measured from the oldest survivor, so it does not
show that the records between that end and the stamp were held without interruption, and `met` does not
report a duty discharged. Continuous coverage across the period is the retention assessment's question,
named in the paragraph above. A document that satisfies the schema and contradicts one of these is a
malformed manifest read as a whole, not a deployment that failed to hold what it promised, and keeping
those two answers apart is the reason the layout is public.

### 5.4 Retention manifest layout, version 2

Version two of the layout above adds one member, `presence`, and changes nothing else: `v`, `at`, `policy`,
`retained`, `retired`, `chain` and `duty` are version one's members, unchanged in name, order, width and
meaning, and a version one document stays whole under its own layout rather than being read as a store that
held nothing. The normative statement of the second layout is
[`packages/receipt/schemas/retention-v2.schema.json`](../packages/receipt/schemas/retention-v2.schema.json),
whose identity carries the version, `https://ashaveri.com/schemas/retention-v2.json`, and
`packages/fixtures/test/retention-doc.test.ts` reads both sections' tables out of this document and holds every
member name, type and required-ness against the schema of its own version in both directions. Where a sentence
here and one of those two files disagree, the schemas are the authority and this prose is wrong. As in section
5.3, the generator that fills these fields is not part of this repository; what is here is the reader and the
writer of these bytes, `packages/receipt/src/retention.ts`, which reads both layouts, refuses at the point of
writing a manifest its own reader would refuse, and is held to the two schemas member for member by
`packages/receipt/test/retention-presence.test.ts`.

**Why a member arrives as a version and not as an option.** Every map in this artifact is closed, so a member
the layout does not define makes a document malformed rather than a member a reader agreed to forget. That rule
has one door out and it is a version number: a `presence` member made optional would let a manifest say nothing
about the appraisal context and be read as a manifest that said it held nothing, which is the pair of findings
this artifact keeps apart everywhere else, and it would leave a reader unable to tell a store that held no
collateral from a deployment that had not been asked. `packages/receipt/src/retention.ts` asks a document's `v`
of `RETENTION_FORMAT_VERSIONS`, the set, rather than comparing it to a literal, because a literal is the
defect this class of change produces: a reader that answered a second version by falling through to the branch
written for the first reports a document it never read as one it did, and every gate stays green while it does.
The same list is what the epoch inventory's fold and the published vectors are built against.

**What the two documents attest, and which half each one carries.** This manifest states what one store held at
one instant: the receipts it kept, the ones it retired and on which bound, and from this version the collateral
and validity documents it had beside them. The epoch inventory states what a run of sealed packs adds up to
across those instants, and it is the only place the folded interval lives:
`packages/receipt/epoch-inventory.cddl`, its reader, and the section "What a run states about itself" of
[epoch-inventory-v1.md](epoch-inventory-v1.md). Neither statement replaces
the other and neither is readable as the other. A manifest cannot say that any of the material it names is
reachable, is still on the volume, or will be there when a reader arrives, because it holds no bytes and no
clock outside the instant it stamped; an inventory cannot say what a store held, because it carries no presence
observation of its own and folds only the ones the retention manifests it seals state. So a reader that wants to know
whether material named by one receipt's anchor was there across a period asks the retention manifest which documents the
store held at each sealing instant, asks the inventory which of those retention manifests the run seals and what
interval their observations add up to, and holds neither answer as the other. The artifact that states an observation is
not the artifact that states a reach, and the reason both say so in their own words is that a reader holding one
of them alone cannot see the half the other carries.

**How far back the two together reach.** The interval an inventory states and the window a store reports are two
framings of one history, and neither is the other: a store bounds its retained set inclusively because it names
stamps that are on the volume, and a run's windows are half-open because that is what lets the windows of a run
meet without overlapping. `packages/receipt/src/horizon.ts` folds the two into one reach. It takes a verified
inventory's window and the live store's retained window, puts each into the half-open framing, joins the
stretches that touch, and states the longest continuous one, with every interval between two stretches reported
as a gap rather than smoothed into a figure that spans it. So a deployment whose live file holds 184 days and
whose sealed run reaches back five years is answered five years, while a run that stops where the file starts is
answered as two stretches and the interval between them. It states no verdict unless the caller hands in the
article and the period it takes that article to require, and when it does, it states the two figures it compared
beside the answer: which period is owed is settled outside this package, and a fold that answered it unprompted
would be this repository reading the law.

| Member | Type | Required | What it states |
|---|---|---|---|
| `v` | `2` | yes | Format version, one constant per layout rather than a discriminant. A reader refuses a version its set does not name rather than reading the bytes under rules written for another version. |
| `at` | `integer` | yes | Unix seconds, the instant generation began, stamped before the store is read so a slow store cannot date the window later than it was. `presence` states what was held at this same instant and at no other. |
| `policy` | `object` | yes | The bounds the deployment asked the store to enforce, as intention. |
| `policy.maxAgeSeconds` | `integer` | no | A receipt is served while its stamp is at or after `at` less this. Absent means no age bound; zero is a bound that keeps almost nothing. |
| `policy.maxCount` | `integer` | no | How many receipts are served. Absent means no count bound. |
| `retained` | `object` | yes | What the store holds right now, copied from the store itself. |
| `retained.from` | `integer` | yes | Unix seconds, inclusive: the oldest stamp still held, and zero with a count of zero for an empty store. |
| `retained.to` | `integer` | yes | Unix seconds, inclusive: the newest stamp still held. Both edges are inclusive, which is not the half-open interval a pack answers for. |
| `retained.count` | `integer` | yes | How many receipts sit between them. The member that decides whether `from` means anything. |
| `retired` | `object` | yes | What left, in total and event by event. |
| `retired.byAge` | `integer` | yes | Receipts retired for falling past the age bound, including any dropped since the last compaction wrote. |
| `retired.byCount` | `integer` | yes | Receipts retired because the count bound evicted them, on the same basis. |
| `retired.trims` | `array` | yes | One entry per compaction, oldest first. Empty means nothing has been compacted, which is not the same as nothing having been retired. |
| `retired.trims[*].at` | `integer` | yes | Unix seconds, the stamp that compaction wrote. |
| `retired.trims[*].byAge` | `integer` | yes | How many it removed for age. |
| `retired.trims[*].byCount` | `integer` | yes | How many it removed for count. |
| `retired.trims[*].under` | `object` | yes | The bounds in force then, read off that trim record's own payload rather than out of memory. |
| `retired.trims[*].under.maxAgeSeconds` | `integer` | no | The age bound at that moment, absent if none was configured. |
| `retired.trims[*].under.maxCount` | `integer` | no | The count bound at that moment, absent if none was configured. |
| `chain` | `object` | yes | The two endpoints a reader walks between, stated here as the store reports them. |
| `chain.anchor` | `string` | yes | Sixty-four lowercase hex characters: the digest the oldest retained receipt was chained from. |
| `chain.head` | `string` | yes | Sixty-four lowercase hex characters: the digest of the last receipt in the chain. |
| `duty` | `object` | yes | The article the manifest is written against, the period taken from it, the time held, and the comparison. |
| `duty.article` | `string` | yes | Which obligation: `19(1)`, `19(2)` or `26(6)`. |
| `duty.requiredSeconds` | `integer` | yes | Seconds the deployment takes that article to require, never below one. |
| `duty.heldSeconds` | `integer` | yes | Seconds from the stamp of the oldest surviving record to `at`, or zero for a store holding nothing. This is a span between two ends, not a record that every receipt across the period was held. |
| `duty.met` | `boolean` | yes | Whether that span is at least `requiredSeconds`, computed by the writer. The comparison is arithmetic over two stated integers and does not prove continuous retention; the retention assessment answers that question. |
| `presence` | `object` | yes | The appraisal context this store held at `at`, in the two families it arrives in. Required, and never read as optional: a manifest that said nothing about a family would be a malformed document rather than a store that held nothing. |
| `presence.collateral` | `object` | yes | The vendor-signed material held at `at`: the count the store gave and one entry per document. |
| `presence.collateral.count` | `integer` | yes | How many collateral documents the store held. The reader recomputes it against `presence.collateral.held` and a manifest whose two disagree is malformed. |
| `presence.collateral.held` | `array` | yes | One entry per held document, in no order that bears anything, matched by the digest each names. The list carries no floor: an empty one beside a count of zero states that nothing was held of this family. |
| `presence.collateral.held[*].sha256` | `string` | yes | Sixty-four lowercase hex characters: sha256 over the document's bytes as they sat on the volume. One digest named twice inside one family is a refusal, because a fold that met it twice cannot tell one document stated twice from two documents. |
| `presence.collateral.held[*].under` | `object` | yes | What that document was believed under, as a label and a digest. |
| `presence.collateral.held[*].under.kind` | `string` | yes | `root` for the self-signed end the material is read under, `chain` for the sequence the document was presented by. |
| `presence.collateral.held[*].under.value` | `string` | yes | Sixty-four lowercase hex characters: the digest of the bytes carrying that root or that chain end. |
| `presence.validity` | `object` | yes | The validity material held at `at`: the window and the appraisal the same evidence was read in, stated the same two ways as the collateral family. |
| `presence.validity.count` | `integer` | yes | How many validity documents the store held, recomputed against the list beside it. |
| `presence.validity.held` | `array` | yes | One entry per held document, matched by the digest it names, with no floor for the same reason the collateral family has none. |
| `presence.validity.held[*].sha256` | `string` | yes | Sixty-four lowercase hex characters: sha256 over that document's bytes as they sat on the volume. |
| `presence.validity.held[*].under` | `object` | yes | What that document was believed under, as a label and a digest. |
| `presence.validity.held[*].under.kind` | `string` | yes | `root` or `chain`, the two ways a held document is believed. |
| `presence.validity.held[*].under.value` | `string` | yes | Sixty-four lowercase hex characters: the digest of the bytes carrying that root or that chain end. |

Every block is closed here exactly as it is in section 5.3, and it reaches the two policy blocks, the window,
the retirement history, each trim event, the chain, the duty, the presence block, each family, each held
document and each root or chain value alike. `presence` beside a `v: 1` document is that rule's most important
case: the reader refuses the combination rather than reading it as a manifest that held nothing, and a reader
that dropped the member instead would fold a run whose store had said something the layout it was reading says
nothing about.

**What a presence block states, and what it cannot.** It states one thing: at the instant in `at`, this store
held these documents, this many of them, each under this value. That statement stays true whatever happens to
those bytes afterwards, which is the property the whole shape is built on and the reason no member here is
forward-looking. What it does not state is that the material is reachable, that the bytes are still anywhere,
that a reader could fetch them, or that the belief recorded in `under` was well founded: this artifact carries
no copy of any of those bytes, no verifier for any of those signatures, and no clock outside its own instant.
Whether a root signs what it claims to, and whether a chain runs to it, are a reader's own checks with its own
pins. The block is what makes a retired document visible rather than merely absent: a digest named at one sealing
instant and not named at the next is a document that left, and only the fold across a run can see the pair.

**The fold, and the three refusals it owes.** The observations above are per instant. The interval a reviewer
actually asks for, the period across which the material a run names was present, is assembled by
`verifyEpochInventory` in `packages/receipt/src/epoch-inventory.ts` from the retention manifests the run's own entries
seal, and three disagreements are refused there rather than footnoted: a digest named at two instants and not
between them, which is a gap inside the period the run states it attests
(`EPOCH_INVENTORY_PRESENCE_GAP`); an observation arriving under a digest no entry of the run seals, which is a
bare retention manifest handed to a reader rather than evidence, and is refused on the digest rather than read as the
run's own statement (`EPOCH_INVENTORY_PRESENCE_UNSEALED`); and a `window` the inventory states that reaches
further than the observations reach (`EPOCH_INVENTORY_PRESENCE_WINDOW_TOO_WIDE`). Those three belong to the
inventory and its rows are in [error-codes.md](error-codes.md) beside the rest of that container's family; they
are named here because a reader of this artifact is the one handed both halves and is the party the confusion is
possible for. Nothing in this layout refuses any of them, and nothing in it can: a retention manifest states one instant
and has no neighbours to compare it with.

## 6. Versioning

The payload has two versions. Version 1 states seventeen members: section 3's twelve fields beside
`v`, then a required `mk`, `sd`, `cva` and `itm`. Version 2 states those seventeen and `enc`, one name
appended to that list, and `enc` is why the number exists. Under a session `req` and `res` are digests of
the ciphertext that was actually transmitted, so both keep their name, their type and their width while
what they attest moves, and a reader written before the change would recompute them over the plaintext it
held, match both, and report a verified receipt for a document attesting other bytes under the same names.
That is the failure a version member catches and no member beside it can, because every field such a
document carries is well-formed read on its own. A version says what a receipt attests rather than
which software wrote it, so each of those four names is required rather than optional at either number: a reader that
left one out would verify a receipt missing that claim and read its own silence as the deployment's. `enc`
is required of the newer number for the same reason once more: the plain reading is the value
`sch: "none"`, and a member a reader could leave out would be readable as a statement the document never
made. Version 1 is frozen in content, and every document signed under it is read exactly as it was written.
A payload map is closed, so a member the version a document names does not define is a malformed payload (`BAD_PAYLOAD`)
rather than a member the reader
agrees to leave out: that is what makes "every receipt names an `mk`" a fact of the format rather than an
expectation about it, and the same fact about `sd`, `cva` and `itm`. The rule
is not the payload map's alone: the six maps nested inside it, `meas`, `att`, `tok`, `mk`, `sd` and
`cva`, carry no `...` in the normative CDDL either, and `@ashaveri/receipt`
refuses an undefined member of any of them with `BAD_PAYLOAD` rather than reading what it names there
and dropping the rest. The element of `itm` is closed by the reader that walks it, and a collateral slot's
arm and an `enc` arm by the reader that resolves the label in it, because no single member list answers for
both arms of a choice or reaches inside an array, and each refusal names the position it reached: `cva.col`,
`enc`, or `itm[2]`. The signed `Ashaveri-Protected-Header` closes with them, and a label its three
do not name is refused there with `BAD_PROTECTED_HEADER`, before any of the three is read. A reader
that rebuilt a nested value from only the members it knows would
leave its holder no way to tell a receipt that attested one thing from one that attested that thing
and something more, which is the same silence `mk` exists to refuse: a reader of a payload naming none
would find nothing about a mark, and verify a receipt over an unmarked response exactly as readily as
over a marked one. `sd`, `cva` and `itm` are required for the same reason each on its own would: a
receipt whose stamp names no source, whose appraisal recorded no context, and whose response holds no
items is three silences a verifier cannot see from inside the document. The deployment manifest is a different document, and it still
carries a single version, `v: 1`, for a reason that is not the receipt's.

A deployment manifest's parser reads the members it names and leaves the rest, at the top level and inside each entry
of `keys[]`, which is the opposite trade to the closed payload map above and is made for the opposite
need: a deployment manifest is a deployment's current statement about itself, and the only way it can grow while
clients update at their own pace is for a reader to be permitted to leave what it does not know alone.
That is why the epoch and validity start of section 4.4 are two optional members of a `keys[]` entry
rather than `v: 2`. A deployment manifest carrying neither stays valid, and a member is refused by
nothing that accepts it. A version move is the expensive side of that trade: `parseManifest` refuses a
`v` it does not implement, a client fetches the deployment manifest inside every receipt verification
rather than only when it wants the deployment's identity, so a deployment that published `v: 2` would
leave every un-updated client of its own able to verify no receipt at all, including the receipts no
epoch rule touches.

What an un-updated client does with the richer document is the other half of that judgement, and it is
refusal in the direction that matters and silence in the direction that does not. It parses a windowed deployment
manifest, leaves `epk` and `validFrom` inside `keys[]` where they are, resolves a receipt key by kid as it
always did, and enforces no epoch, which is precisely what it enforced before the members existed. It
cannot be talked into accepting a key the deployment withdrew, because a withdrawn entry is a key it no
longer finds. And it never reads a sealed document as anything but a refusal: CBOR bytes do not parse as
JSON, so a client from before the wrapper answers `BAD_MANIFEST` at that route rather than trusting a
document it could not read. Serving a sealed manifest is therefore a compatibility event an operator
decides, which is why a deployment that was handed no manifest signing key keeps serving the plain
document instead of being upgraded into it.

Which versions a call reads is a setting rather than a fact about the format. `acceptedVersions`
names them on both `verifyReceipt` and `decodeReceipt`, and its default is every version the
package parses, which is `[1, 2]`. The same set reaches the client path, where
`verifyCompletionReceipt` and `GatewaySession.verifyReceipted` take it, and the command edge, where
`ashaveri verify-receipt --accept-version <n>` carries it, and an omitted flag reads the parsed set,
exactly as the library default does. An empty list is how a caller says it reads no receipt at all; a
document naming a number outside the set this package parses is refused under either setting. A version
outside the accepted set and a version no format has ever used get one answer, `UNSUPPORTED_VERSION`, because
which of the two it was is a fact about the reader rather than about the bytes, and two codes would
let a caller probe where a release's knowledge ends. A `v` that is not an integer at all is a
malformed payload and gets `BAD_PAYLOAD`, the same answer as any other mis-typed member, and "not an
integer" is meant of the CBOR major type: the float `1.0` is not an integer written in a second way,
it is another type, and it reaches a reader as the number 1. That is why the refusal is made while the
payload is decoded rather than where its version is read, and why `1.0` gets `BAD_PAYLOAD` while `2`, `3` or `4`,
an integer this format does not name, gets `UNSUPPORTED_VERSION` naming the number it read.

What the version is for is a rule about the next change rather than a debt to an earlier one: a
verifier refuses a `v` it does not implement before it reads one member of a payload, so a format
that gains a name has to move `v` rather than make the name optional. An optional member is
a claim a reader can be silent about; a refused version is not, and it is refused with the number it
read named in the message. That is the whole of why the four members above sit inside one number rather
than beside it. A number earns its place in the set where bytes exist under it, and a reader is owed
no rule for a number no bytes were written under.

The `"software"` kind and the rule that ties `m` to its kind need no number of their own, because the
contract above covers the direction that matters: a kind a reader does not implement is refused rather
than read as a TEE it does not know, so a reader with no rule for `"software"` rejects a software
receipt instead of misgrading it as a hardware claim. The other direction is a tightening rather than a
break, and what a reader that does not apply it loses is a refusal: it reads the receipt and waves
through the mismatched pair that `receipt-meas-mismatch-v1` exists to catch.

## 7. Published compatibility

A published version of these packages carries a promise about the bytes it can read, and that promise is
worth more than the version number, because the bytes are already in other people's hands. The table is the
promise read off the shipped readers: one row per document family whose layout this repository defines, the
package that ships the reader, the entry point a consumer calls, and the format versions that reader parses.

| Document family | Ships in | Reader a consumer calls | Versions parsed |
|---|---|---|---|
| Receipt payload | `@ashaveri/receipt` | `verifyReceipt`, `decodeReceipt` | 1 and 2 |
| Evidence pack manifest | `@ashaveri/receipt` | `decodePack` | 1 |
| Technical export manifest | `@ashaveri/receipt` | `decodeExport` | 1 |
| Redaction manifest | `@ashaveri/receipt` | `decodeRedaction` | 1 |
| Epoch inventory | `@ashaveri/receipt` | `decodeEpochInventory` | 1 |
| Destruction receipt | `@ashaveri/receipt` | `decodeDestructionReceipt` | 1 |
| Retention manifest | `@ashaveri/receipt` | `parseRetentionDocument` | 1 and 2 |
| Disclosure record | `@ashaveri/receipt` | `parseDisclosureRecord` | 1 |
| Model inventory record | `@ashaveri/receipt` | `parseModelInventory` | 1 |
| Hold record | `@ashaveri/receipt` | `parseHoldRecord` | 1 |
| Incident preservation bundle | `@ashaveri/receipt` | `parseIncidentBundle` | 1 |
| Deployment manifest | `@ashaveri/sdk` | `parseManifest` | 1 |
| Capture record | `@ashaveri/sdk` | `parseCaptureRecord`, `assessCapture` | 1 |
| Import envelope | `@ashaveri/sdk` | `parseImportEnvelope`, `readImportEnvelope` | 1 |
| Retention assessment | `@ashaveri/sdk` | `parseRetentionAssessment` | 1 |
| Verification policy file | `@ashaveri/sdk` | `parsePolicyFile`, `loadPolicyFile` | 1 |
| Anchor provenance ledger | `@ashaveri/attest-core` | `verifyAnchorLedger`, `parseAnchorLedger` | 1 |

Three published packages add no document family of their own: `@ashaveri/cli` renders these readers as a
command, `@ashaveri/collateral` fetches, classifies and retains vendor attestation collateral, and
`@ashaveri/fixtures` publishes and loads the vectors these readers are measured against.

Three of the six publish a package name no registry serves, and that is a stated position rather than
something left behind. `@ashaveri/cli`, `@ashaveri/sdk` and `@ashaveri/fixtures` each list
`@ashaveri/signerd`, the gateway their suites mint signing credentials against, under `devDependencies`, and
packing a package rewrites that workspace range into the exact version the private package states. Nothing
resolves it: a consumer installs the dependencies of a package, never the devDependencies of that package's
publisher, so the name sits in metadata read while a package is developed and in no install of it. The
boundary holds in the other direction too, because an installed command cannot import a package it is never
handed: `packages/cli/src/records.ts` declares the gateway's credential record and its record limit a second
time instead of depending on `@ashaveri/signerd`, and that second declaration is weighed against the first by
behaviour rather than by a comment: the credential file `ashaveri credential add` writes is read back through
`loadCredentialFile`, the gateway's own loader, which accepts it and returns the id and the rate the command
stated. `packages/fixtures/test/publish-manifests.test.ts` holds the position to the
manifests: a private package name is refused in `dependencies`, `peerDependencies` and
`optionalDependencies`, and admitted in `devDependencies` for those names and no other. The same file reads
this paragraph back and compares the names its enumeration states to the list it keeps, so a fourth package
taking the same dependency arrives as an edit to both or as a failing test, rather than as drift.

Each publishable manifest also declares a `prepack` script that builds that package before a packer reads its
directory, and the two packers disagree about what the manifest keeps of it: `pnpm pack` runs the script and
drops the field from the manifest it writes into the tarball, while `npm pack` runs it too and keeps the field,
and `.github/workflows/publish.yml` packs every package with the former and publishes the artifact with the
latter.

Documents whose layout a vendor defines are read by these packages too and are not in the table, because the
version numbers they carry belong to their issuers and move on a vendor's schedule rather than on this
repository's. What a published release promises of each is that it refuses a version it does not implement
instead of reading it as one it does: the dStack attestation envelope `decodeAttestation` opens must state
version 1 and is answered `UNSUPPORTED_VERSION` when it states another; the AMD SEV-SNP report
`parseSnpReport` reads accepts versions 2 and 3 and refuses any other as `MALFORMED_REPORT`; the Intel TDX
quote whose signature `verifyTdxQuote` reads is parsed at quote version 4 alone and answers
`UNSUPPORTED_QUOTE` beside the number it found; and the NVIDIA device evidence `parseNvidiaEvidenceBundle`
unpacks requires SPDM version 1.1 in both directions of the exchange. The trust material these documents
chain to is in [trust-anchors.md](trust-anchors.md), and it is versioned by its own issuers.

Each family carries its own version member and no two of these numbers move together: a pack stamped at the
second version of its own layout says nothing about which payload versions the receipts inside it name. The
rule the families share is the one section 6 states at the payload, where it was first decided: a number
joins the set a reader parses where documents exist under it. A version nobody has written bytes under is a
rule for a document no reader will ever be handed, so it is neither declared in advance nor reserved, and a
reader owes it no behaviour.

What a reader does on meeting a version outside its family's set is refuse it rather than read it as a
version it has rules for. Which code arrives is not uniform across the published readers, and a caller that
keys on the code alone learns the document for some families and not for others. Every container
`@ashaveri/receipt` ships, and the ledger reader in `@ashaveri/attest-core`, answers a code carrying that
family's own name: `UNSUPPORTED_VERSION` at the receipt payload, `PACK_UNSUPPORTED_VERSION` at the pack, and
the same shape at the export, redaction, epoch inventory, destruction receipt, retention, disclosure record,
model inventory, hold record and incident bundle readers, so for those the code says which document was
handed in. Three of the five `@ashaveri/sdk` families answer the payload's `UNSUPPORTED_VERSION`: the capture
record, the import envelope and the retention assessment. For those three the code says only that a version
was outside a reader's set, and it is the refusal's message, which states the version found and the versions
that reader implements, that names the document. The verification policy file answers `POLICY_FILE_INVALID`
at its version guard, and that is the code this loader gives every refusal about how a document is written: a
text that is not one JSON object, a key written twice, a field of the wrong type, an anchor path that climbs
out of the directory holding the file, and a `v` that is not the version the loader reads. The refusals that
are not about how the document is written carry codes of their own: `POLICY_EMPTY_PIN` for a pinning field
present and empty, `POLICY_NOTHING_PINNED` for a document pinning nothing a verifier would weigh,
`POLICY_ANCHOR_UNREADABLE` and `POLICY_ANCHOR_DIGEST_MISMATCH` for the bytes at a pinned root, which
`loadPolicyFromText` reads and `loadPolicyFile` reaches by the same call, and `POLICY_FILE_UNREADABLE` for the
file that second one opens. So a policy at the wrong version is indistinguishable by code from a policy with a
key written twice, and distinguishable from one that pins nothing, pins an empty list, or names a root whose
bytes cannot be read or do not hash to the digest. As with the three families above, it is the refusal's
message, naming the version found and the version the loader reads, that says which of them happened.
`parseManifest` is the outlier: it throws a plain `Error` naming the document and the
member it objected to, and it carries no code of its own. The loader `readDeploymentManifest` catches that
error and re-raises it as `BAD_MANIFEST`, the code every failure of that parser shares, so through the loader a
manifest written at a version it does not read is answered exactly as a manifest with a typo in it. A reader
does not accept the
members it happens to know and leave the rest: the payload map is closed, as section 6 says, and the number
a document names is settled before one member of it is weighed. `ashaveri verify-handover` and
`ashaveri verify-receipt` carry that answer out of the installed package to the terminal, in the `code`
field of the verdict and in a nonzero exit.

**What a consumer should expect from a new package version.** A release at the same major number reads every
version this release reads, and it may read more. It changes nothing about what a document these readers
already accepted attests: a receipt that verified under a key and a set of inputs verifies under that key
and those inputs at the next release, because a document signed under a number is read exactly as it was
written. A new package version may add a row, add a function, or refuse more sharply a document that was
always ambiguous. Taking a version away from a published reader is a different act, and it is a new major
version: a consumer who pinned an older release keeps the set that release stated, and no upgrade decides on
their behalf which of their receipts are still readable.

**What a consumer should expect from a new format version.** Bytes written under a number this release does
not parse are refused by this release, and that refusal is the promise rather than a gap in it. A deployment
that begins issuing a newer document knows every un-updated verifier stops reading it loudly instead of
reading it as the shape it knows, which is why the payload gained `enc` as a new version rather than as an
optional member. Where a format can grow without splitting its audience it does: the deployment manifest is
read by a parser that leaves the members it does not name alone, so an epoch rule arrived as two optional
members of a `keys[]` entry and every client written before it keeps working. Sections 4.4 and 6 state that
pair of trades, and the choice between them belongs to the format, not to the package number.

The published suites are what make the table above checkable by someone holding no copy of this repository.
Each file in `@ashaveri/fixtures` states the format version its rows are written under and the verdict a
conforming reader owes every row, so a release that changed what an old number means answers differently from
the published file, and a reimplementation that runs none of this code is measured against the same rows.
[vectors.md](vectors.md) is that inventory.

## 8. References

- RFC 8949, Concise Binary Object Representation (CBOR); section 4.2.1 Core Deterministic Encoding
- RFC 9052, CBOR Object Signing and Encryption (COSE): Structures and Process, as updated by
  RFC 9338, CBOR Object Signing and Encryption (COSE): Countersignatures. RFC 9052 removed all
  countersignature text from itself, and RFC 9338 supplies it again. Neither document changes the
  two parts this format rests on: the Sign1 structure (section 4.2) and the Sig_structure
  (section 4.4).
- RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA)
- [Ashaveri threat model](threat-model.md)
