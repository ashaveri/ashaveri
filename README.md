<div align="center">

<a href="https://github.com/ashaveri/ashaveri">
  <img src="assets/ashaveri-banner.png" width="1200" alt="ashaveri. Change the model. Keep the evidence." />
</a>

<a href="https://github.com/ashaveri/ashaveri/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ashaveri/ashaveri/ci.yml?branch=main&label=CI&labelColor=0A1517&color=0FA5A0" alt="CI on main" /></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-E8B84B?labelColor=0A1517" alt="License: Apache-2.0" /></a>
<a href="tsconfig.base.json"><img src="https://img.shields.io/badge/TypeScript-strict-3178C6?labelColor=0A1517" alt="TypeScript strict mode" /></a>
<a href="#packages"><img src="https://img.shields.io/badge/version-0.1.0--dev-0B7A77?labelColor=0A1517" alt="Version 0.1.0 in development" /></a>

<!-- Badge markup for the six packages this workspace publishes, held here for the release that
replaces the static version badge above. @ashaveri/signerd joins this list, the Status sentence
and the package table in the same change that drops its "private" flag.
<a href="https://www.npmjs.com/package/@ashaveri/sdk"><img src="https://img.shields.io/npm/v/@ashaveri/sdk?label=@ashaveri/sdk&labelColor=0A1517&color=0FA5A0" alt="@ashaveri/sdk on npm" /></a>
<a href="https://www.npmjs.com/package/@ashaveri/receipt"><img src="https://img.shields.io/npm/v/@ashaveri/receipt?label=@ashaveri/receipt&labelColor=0A1517&color=0FA5A0" alt="@ashaveri/receipt on npm" /></a>
<a href="https://www.npmjs.com/package/@ashaveri/attest-core"><img src="https://img.shields.io/npm/v/@ashaveri/attest-core?label=@ashaveri/attest-core&labelColor=0A1517&color=0FA5A0" alt="@ashaveri/attest-core on npm" /></a>
<a href="https://www.npmjs.com/package/@ashaveri/collateral"><img src="https://img.shields.io/npm/v/@ashaveri/collateral?label=@ashaveri/collateral&labelColor=0A1517&color=0FA5A0" alt="@ashaveri/collateral on npm" /></a>
<a href="https://www.npmjs.com/package/@ashaveri/cli"><img src="https://img.shields.io/npm/v/@ashaveri/cli?label=@ashaveri/cli&labelColor=0A1517&color=0FA5A0" alt="@ashaveri/cli on npm" /></a>
<a href="https://www.npmjs.com/package/@ashaveri/fixtures"><img src="https://img.shields.io/npm/v/@ashaveri/fixtures?label=@ashaveri/fixtures&labelColor=0A1517&color=0FA5A0" alt="@ashaveri/fixtures on npm" /></a>
-->

</div>

# ashaveri

ashaveri is the evidence layer under an AI workflow: OpenAI-compatible inference where every
completion comes back with a signed receipt. A receipt is a COSE_Sign1 document binding the request
hash, the response hash, the model, the weights manifest, and the measurement of the confidential
hardware that answered, and `@ashaveri/sdk` verifies it before your code sees the answer. No
verification service Ashaveri runs sits in the loop, and the checks are cryptographic rather than
something Ashaveri answers for you: they run in the copy of this code you build, and the hardware
trust roots, AMD's, Intel's and NVIDIA's published keys, ship inside `@ashaveri/attest-core`. The
only thing this project has decided to run a service for is vendor attestation collateral, the
revocation information and TCB info a verifier would otherwise fetch from the chip vendor itself,
offered as a convenience and as a second source rather than as a precondition; that decision, what
it covers and what it leaves to you are in [Attestation collateral](#attestation-collateral).

## Status

The six publishable packages are at `0.1.0` and none of them is on a registry, so take them
from this repository: `pnpm install && pnpm build`, then import them by path or link the workspace.
Those six are `@ashaveri/receipt`, `@ashaveri/attest-core`, `@ashaveri/sdk`, `@ashaveri/collateral`,
`@ashaveri/cli` and `@ashaveri/fixtures`: every one of them declares the floor its code is checked on,
in `engines.node`, and builds itself before a pack takes its bytes. The seventh row of the table,
`@ashaveri/signerd`, joins the release in the change that drops its `"private": true` flag, and that
commit moves this sentence, the badge list and the package table together.
Publishing is scheduled against a result rather than a date. `@ashaveri/*` goes to npm with trusted
publishing from CI once a receipt issued by confidential hardware, not by the mock gateway, verifies
end to end through the SDK in strict mode.

## Packages

| Package | Purpose |
|---|---|
| `@ashaveri/receipt` | Deterministic CBOR + COSE_Sign1 receipt codec (RFC 8949 / RFC 9052) |
| `@ashaveri/attest-core` | Offline verification of dStack confidential-VM attestations (SEV-SNP and TDX) |
| `@ashaveri/collateral` | Fetches vendor attestation collateral across six origins, refuses a document that is stale or unsigned, and classifies and retains it under the cache rule each origin declares, so a verifier reads its trust roots from a package rather than from the chip vendor at the moment of verification |
| `@ashaveri/sdk` | Client SDK: `AshaveriClient` and `wrapOpenAI` with receipt verification |
| `@ashaveri/signerd` | Receipt-signing gateway: mock mode for development, live dStack CVM mode. Every route it serves but the weights manifest fetch demands a credential and checks the scope that route needs, and on those routes a credential-bearing request is rejected on a replay or a spent rate bucket before the route answers. The weights fetch reads no header, so a credential presented on it is not verified, not spent and not refused: that request is answered by the route itself, which answers 200 with the bytes when the deployment holds a manifest under that digest and 404 when it holds none. Every request writes one access-log line. A live start requires `--credentials-path` and `--access-log-path` |
| `@ashaveri/cli` | `ashaveri` binary: `verify` for offline attestation checks, plus `keygen`, `credential` and `accesslog` operator commands, with CI-friendly exit codes |
| `@ashaveri/fixtures` | Golden conformance vectors shared by every implementation |

## Development

```bash
pnpm install
pnpm build
pnpm test
pnpm typecheck
pnpm lint
```

`pnpm lint` checks types through the declarations `pnpm build` emits, so the build has to
run first; CI uses that order.

The receipt wire format is normatively defined in `packages/receipt/receipt.cddl`,
with the full protocol in [docs/receipt-spec.md](docs/receipt-spec.md) and the
threat model in [docs/threat-model.md](docs/threat-model.md). Every error code those
packages throw, with what raises it and what a caller should do, is tabulated in
[docs/error-codes.md](docs/error-codes.md). Who may call at all is
[docs/access-control.md](docs/access-control.md): the admission checks every route runs,
the scope each one needs, and what the per-request access log holds, how long it keeps it,
and how a line is erased. The published conformance vectors are in
[docs/vectors.md](docs/vectors.md). That document says what a
reimplementation in any language is measured against, and how to read each suite.
Fixtures and vectors are regenerated deterministically
with `pnpm --filter @ashaveri/fixtures generate`, and the `generate:` variants named in
that document. What the evidence behind a receipt looked like as it arrived, and the record that would
hold those original bytes beside the context that made them verifiable, is
[docs/capture-v1.md](docs/capture-v1.md): the layout member by member, what each one lets a reader
conclude, and what none of them can. Whether a store can prove it held every record across a period is
[docs/retention-assessment-v1.md](docs/retention-assessment-v1.md): the members a deployment declares, the
observations a checkpoint and a pinned head have to support, and why a span between two timestamps is not one.
What a message may carry besides plain text, which part shapes this gateway answers and which it refuses, and what
the mock's figures count, is [docs/multimodal-admission.md](docs/multimodal-admission.md).

Reporting a vulnerability and submitting a change have their own pages:
[SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Verifying inference receipts

Start the mock gateway, then call it through the SDK:

```bash
node gateway/dist/cli.js --mock --port 7173
```

A mock run that proxies a real model names it, so a receipt states the id that answered rather than
`mock-model-1`:

```bash
node gateway/dist/cli.js --mock --port 7173 --model <id> --weights-manifest <file> --upstream <url>
```

Both flags travel together. Naming a model without the file would leave every receipt carrying a digest
the weights route has no bytes for, so that pairing is refused at start rather than served half.

Every route a signerd gateway serves but the weights manifest fetch refuses a request that names no
credential, so the client signs each request with one. The weights manifest is the one document a
gateway hands to a caller that presents nothing: whoever holds a receipt can fetch the bytes its `wts`
names at `GET /v1/weights/<wts>` and check that sha256 of the response is that digest, and
`docs/receipt-spec.md` section 4.8 states that route. Nothing in `@ashaveri/sdk` makes that fetch; it
parses `wts` out of a deployment manifest document, and the check the route enables is one a caller runs
for itself. `--mock` prints a development credential at start-up: the id
`dev`, and a key generated when that process starts and gone when it stops. That record is a fixture
of a process that refuses nothing real. `dev` names nothing outside the run that printed it, and a
live gateway answers from the credential file its operator installed, where an id the file does not
carry is refused exactly as a bad signature is. `credentialFromEnv` reads the id and key from the
environment:

```ts
import { AshaveriClient, credentialFromEnv } from '@ashaveri/sdk';

// ASHAVERI_CREDENTIAL_ID=dev ASHAVERI_CREDENTIAL_SECRET=<the privateKeyHex the gateway printed>
const client = new AshaveriClient({
  baseUrl: 'http://127.0.0.1:7173/v1',
  credential: credentialFromEnv(process.env),
  // Required, with no default: what one streamed response may carry is the caller's decision to make.
  streamLimits: { maxBytes: 1_048_576, maxEvents: 4_096 },
});
const { completion, receipt } = await client.chat.completions.create({
  messages: [{ role: 'user', content: 'hello' }],
});
// receipt is a verified COSE_Sign1: its hashes bind the exact request and
// response bytes, the model, the token metering, and the claimed measurement.

const stream = await client.chat.completions.stream({
  messages: [{ role: 'user', content: 'hello' }],
});
for await (const chunk of stream) {
  process.stdout.write(String(chunk.choices[0]?.delta.content ?? ''));
}
```

Streamed text is provisional until iteration finishes and `receipt` settles; in strict mode,
`attestation` settles with it. A stream is read under the `streamLimits` the client was built with:
`maxBytes` bounds the body and `maxEvents` bounds the `data:` frames yielded, both are required, and a
client built without them, or with a bound that is not a positive whole number, is refused at construction
rather than streaming uncapped. Passing either bound rejects the iterator with `SdkError` code
`STREAM_LIMIT_EXCEEDED`, and its message names which bound fired, the number it was and what arrived; both
promises settle to that same rejection, so a refusal never leaves an unsettled verification behind. The
frames a stream yields are read by the same rule the receipt's item digests are issued under, so a body
written with carriage returns, with line feeds, or with the pair gives the client the items its receipt
attests. Breaking out of iteration cancels the unfinished response, and a caller
can await `stream.cancel()` to end a pending read. Cancellation settles both promises to null when
neither has settled, because no complete response was verified. A read, parse or verification error
rejects both promises with that error. A gateway upstream timeout surfaces as `SdkError` code
`UPSTREAM_TIMEOUT`, and its message names the connect, first-byte or idle bound that fired.

For existing code built on the official `openai` client, `wrapOpenAI(client)` wraps the
client's fetch so the same verification runs transparently, with receipts available through
`client.ashaveri.getReceipt(id)`. Verification modes are `off`, `receipt` (default), and
`strict`. Strict mode requires a policy pinning keys, issuers, instances and measurements, and
adds the hardware step: it fetches the evidence whose digest the receipt signed, verifies the
platform signature offline, and refuses a document whose report data or measurement disagrees
with this request and the receipt. `@ashaveri/attest-core` bundles Intel's SGX root CA, the
AMD Milan ARK and NVIDIA's device identity root as the roots to chain to;
`policy.trustAnchors` replaces them. A receipt whose `tee` claims a confidential-computing GPU
costs a second fetch, the device bundle from the route beside the platform one, and is refused
unless a device report that signed this request's digest verifies inside it.

A file that travels to a provider by that provider's own upload endpoint leaves the gateway nothing to hash, so
the client can state a digest of it inside the request instead:
[docs/file-anchor-v1.md](docs/file-anchor-v1.md) gives the member, the three answers a verifier can reach with it,
and what neither the claim nor a receipt can show.

`--live` runs the same gateway inside a dStack confidential VM. There the signing key comes
from the guest agent and the measurement, issuer and instance come out of the hardware
evidence rather than from strings; [enclave/README.md](enclave/README.md) is the deployment
procedure.

The mock gateway signs with a development key in process memory, and its measurement, evidence
URL and weights digests are fixed development values. It reports `tee: "software"`, the one kind
in the protocol that claims no hardware protection, so read a mock receipt as proof that the mock
gateway signed those bytes and nothing more. See
[docs/threat-model.md](docs/threat-model.md) for what receipts do and do not prove in mock mode
and in live mode.

## Verifying an attestation

```bash
node packages/cli/dist/cli.js verify attestation.bin \
  --ark amd-ark.pem --ask ask.pem --vcek vcek.pem \
  --expect-measurement <96-hex> --expect-compose-hash <64-hex>
```

SEV-SNP attestations are verified offline against a pinned AMD ARK: the ARK to ASK to VCEK
certificate chain, the VCEK-to-report binding (chip id, product line, TCB), the report's
ECDSA P-384 signature, the guest policy, the runtime event log, and the mr_config to
HOST_DATA binding. Exit code 0 means verified and every `--expect-*` pin matched; 1 means
verification or a pin failed; 2 means usage or input error. Pass `--json` for
machine-readable output and `--report-data <hex>` to bind a nonce. TDX attestations always
verify the event log and RTMR3 replay. With `--intel-root <pem>` they also verify the Intel
DCAP quote signature: the quote's ECDSA P-256 signature under its attestation key, that key
bound by the QE report, and the report bound by a PCK chain that must reach the pinned Intel
root CA. Without it, `quoteSignatureVerified` is `false` on TDX and the CLI says so. Either
way this command fetches nothing, so a verified TDX signature says the quote's chain reaches
the pinned root and stops there: whether the platform's TCB is unexpired, whether its QE
identity is valid and whether its PCK has been revoked are what the vendor's collateral
answers, and `verify-receipt` weighs collateral a pack carries.

A confidential-computing GPU attests on its own: the dStack envelope carries no device
report, so `--gpu-report <bin> --gpu-chain <pem>` supplies a captured NVIDIA SPDM
measurements report and the chain it was signed under, paired by position, and
`--gpu-root <pem>` names the device identity root that chain must reach. Each report's
ECDSA P-384 signature is verified offline under that root, and the challenge the device
signed is printed beside the report data above. With `--report-data` pinned, a device that
answered a different challenge fails with `CHALLENGE_MISMATCH`, because it is evidence about
some other request. What the check does not establish is that the device which signed the
report is the one attached to the attesting VM. That needs TDISP, and no purchasable route
provides it, so a composite claim proves a genuine CPU TEE and a genuine device signature
and stops there.

Verification proves an attestation is genuine; pinning turns it into a decision about *this*
deployment. `--expect-measurement` compares the platform launch digest, the SEV-SNP launch
digest or the TDX MRTD, against the value you measured when you built the image.
`--expect-compose-hash` compares the dstack compose hash the platform committed to: on
SEV-SNP it is read from the mr_config document already hashed into HOST_DATA, and on TDX,
where the envelope carries no document, from the `compose-hash` runtime event that the RTMR3
replay ties to the quote. A mismatch exits 1 with code `PIN_MISMATCH` and names both the
observed and the pinned value, so a rebuilt image, an edited compose file, or evidence from
another VM is rejected rather than merely reported. Take pinned values from a source you
trust independently of the deployment under test: a measurement the deployment publishes
about itself is a claim to check against your pin, not a pin.

## Verifying a handover with nothing installed

`pnpm --dir packages/cli bundle` writes `packages/cli/dist/ashaveri-bundle.mjs`: the CLI as one
file, with its dependencies inside it and every import resolved to the standard library. Copy that
one file to a machine that has no checkout, no `node_modules` and no network, and it runs. The
prerequisites are the file, the documents, the inputs named below, and Node.

**Node.** The artifact targets the release this repository is developed against, `26.13.0`, the
version `.nvmrc` names and `engines.node` bounds to `>=26.13.0 <27`. It is plain JavaScript with no
build step at the far end and no native module: nothing is fetched, compiled or installed while it
runs. The acceptance recorded for this artifact ran at `26.13.0` inside a `node:26-slim` container,
image `node@sha256:e4db4c914bf8ad241bd24804fc25d272d89bad97e68cdc8a1414862790a02c39`, with the file
and the documents on a read-only mount, no network and nothing installed, and at `26.13.0` on a host
running that version directly, where `packages/cli/scripts/offline-proof.ts` starts the artifact
twenty-five times from a directory holding no `node_modules`; every command behaved as documented in
both. Treat the
declared range as what is supported and a different `26.x` as something to try before relying on.

**No network, and no route that would take one.** `verify-receipt` reads its deployment manifest from
`--manifest` and refuses every other address, so a receipt pointing its `att.url` at a host does not
make this tool reach that host; the refusal names the file the manifest came from. `verify`,
`verify-handover`, `verify-pack`, `verify-export` and `verify-epoch-inventory` open only the
paths you type. Certificate revocation is not consulted, and no vendor endpoint is called: a verified
platform signature says the chain reached the root you named, not that the platform is still current.

**What each verb needs.**

| Verb | Inputs, all files or the command line |
| --- | --- |
| `verify <attestation>` | The attestation, `--ask` and `--vcek` when the document carries no chain, and a root: `--ark`, `--intel-root` or `--gpu-root`. With no policy and no root flag it trusts nothing you did not name, and says so with `MISSING_TRUST_ROOT`. |
| `verify-receipt <receipt>` | The receipt, `--policy`, `--manifest`, `--nonce`, one of `--request-body` or `--request-hash`, and one of `--response-body` or `--response-hash`. Which payload versions the run reads is `--accept-version <n>`, one number per flag and repeatable: absent means every version the format parses, which is the set the client reads by default; a document stating a number outside the set named here is refused `UNSUPPORTED_VERSION`, in a sentence naming that set and the number the document states; and a number the format parses no document at is this command line's own typing, refused as a usage error before any document is opened. A receipt whose payload names a marking needs the response bytes, not only their digest, because its claim is a region inside them. The report weighs the digest the receipt states against the authenticated manifest's `models[]` declaration for the model it names, and refuses `MODEL_UNDECLARED` when nothing in that declaration carries the id and `WEIGHTS_DISAGREE` when the entry carrying it states another digest; a run whose manifest was not authenticated weighs nothing and both renderings say so, because the model list of a document nobody established is a claim about a deployment rather than a declaration by one. A policy demanding weighed anchor material is answered here and nowhere else on the command line: `--anchor-file <slot>=<file>` hands the document a `held` slot digests and `--anchor-chain <slot>=<file>` the header that arrived beside it, weighed under `--intel-root` and described by the four `--collateral-*` flags, and the report prints the digest the slot states beside the digest those bytes hash to, the root the answer reached and the instant it was read at. A run naming no file keeps the answer it always gave, `ANCHOR_MATERIAL_UNREACHED`, because a slot stating held is not a claim that some reader can resolve it. |
| `verify-handover <document>` | One signed document and `--key` for a receipt, pack, redaction, export, epoch inventory or provenance ledger, or `--manifest-key` for a deployment manifest. A redaction is the one shape that arrives as a pair: the pack its own signature designates travels in `--companion`. A provenance ledger is the shape whose rows name bytes: its three embedded anchors resolve from the reader's own source, and every row naming `test/fixtures/<name>` is checked against the file handed as `--companion` under that bare name. An epoch inventory is the one shape that arrives beside a directory: `--retention-dir <directory>` names the root its run files its retention artifacts under, which is how the fold across which a store reported holding the appraisal context is reached from here, and beside the other six shapes the flag is printed as not consulted, so one line runs across a whole handover. A handover directory can also carry the deployment's weights manifest, the file a receipt's `wts` and a manifest's `models[].wts` are digests of: it travels in `--companion` like the others, and a receipt or manifest reading hashes every companion it is handed and prints which model ids those bytes answer for, which `wts` no handed file digests to, and which handed file answers for nothing the document names. The comparison changes no exit code, because a signature says nothing about which file a caller set beside the document, and no name is asked of the manifest, because the document states a digest and not a filename. It classifies the document by the content type inside its own signature and reads it with the reader for that type. |
| `verify-pack <document>` | The pack and at least one `--key`: every key whose receipts a span crosses, since a pack over a rotation carries signatures from the epochs current then. `--intel-root` beside `--collateral-origin`, `--collateral-platform`, `--collateral-cpu-type` and `--collateral-level`, each keyed `<slot>=<value>`, ask what the material this pack carries says about a platform; the rule for the roots is below. |
| `verify-export <document>` | The export, its `--key`, and one `--companion` per signed item: the original whose digest is recomputed, given by its own name or by a path to it. |
| `verify-epoch-inventory <document>` | The inventory and at least one `--key`: each entry names the kid its own pack was sealed under, so a run assembled across a rotation is answered by the set of keys the caller retained rather than by one pinned key. `--retention-dir <directory>` names the root the run's retention artifacts are filed under, which is the only way this command line reaches the fold across which a store reported holding the appraisal context: each entry states its own artifact as `packs/<digest>/retention-v1.json` or `packs/<digest>/retention-v2.json`, so one file per entry is resolved out of the record rather than named here, and the version two layout is the one stating a holding. Handed and matched, the report prints the attested interval beside the digests it is an interval for; not handed, it says in terms that the possession reading was not attempted and each entry's retention digest prints as the document's own figure; an artifact whose bytes no entry seals is refused by that digest and an entry whose artifact the root does not hold, or whose door holds a file that is not the artifact it names, is refused by name, with no report written either way. Where the interval the observations attest is not the window the run states (every artifact stating no holding, a gap inside the period the run attests, or a window wider than the observations attest), the answer is not that line: the reader refuses the pair, and where the directory states no holding the refusal is `EPOCH_INVENTORY_PRESENCE_WINDOW_TOO_WIDE` with the sentence that its observations name no digest at all, which is a complete directory that cannot say what was held rather than a shortage of files. |

A policy document and a deployment manifest are inputs, and this repository publishes no runnable
pair of them. The committed receipt vectors carry the values a pair has to agree with:
`packages/fixtures/data/receipts/receipt-valid-v1.json` holds the issuer, instance, model, weights,
measurement, digests and issuance time, and `packages/fixtures/data/keys/receipt-key-v1.json` holds
the public half in hex, which is the base64url the pins want. `packages/cli/scripts/offline-proof.ts`
turns those two files into a `policy.json`, a `manifest.json` and the four values above, in a
directory outside the checkout, and it is the readable form of what the pair has to say; one committed
vector reaches `ashaveri verify-receipt` without a built manifest, the row
`paired-with-the-published-receipt-family` of `packages/fixtures/data/manifest-v1.json`, which is the
manifest of the deployment `packages/fixtures/data/receipts/receipt-buffered-v1.cbor` describes, so those
two files answer each other there and the weights comparison asks nothing built of the reader, while the
policy of such a run is still what the recipe above writes rather than a file this repository
publishes. A real handover brings its own: a deployment serves the manifest once, you keep the copy, and
the policy is yours.

**What a run refuses to assume, and prints instead.** Keys come only from the command line, and the
report says which it was handed and whether the document in front of it consulted them. An evidence key
does not authenticate a deployment manifest, so a manifest read without `--manifest-key` comes back
`authenticated: false` beside the reason, at exit 0, which is the narrower question rather than a
pass. `--manifest-key` designates a signer for one run and sits outside the policy digest the report
cites, and the report says that too. A pack's two duty figures are printed as the deployment states
them and judged by nothing here, because whether a duty was owed turns on the mapping revision the
pack names and on the law behind it. What a pack carries is weighed against the roots `--intel-root`
names and against nothing else: no root bundled with the verifier is consulted on this path, the
instant an answer is read at is the stamp the record naming the material was chained at rather than a
clock this run reads, and a run that named no origin and no platform prints every held slot as not
weighed beside the flag that would have supplied one. Whether a pack is all the deployment still holds,
and whether it agrees with the copy a reader held before, are stated as not checked. `--now` is the
clock, and it is how an archived receipt is read at all: the windows close against it, so last year's
receipt judged by
today's clock is a refusal with a code, and a verdict reached at a stated instant is a historical
appraisal of that instant rather than a current one. A date the verifier cannot weigh as a reading of
its own clock, because it is counted in the scale the stamps are not, is refused by name at that entry
before it closes a window on anything, so a caller who mixed the two is told about the clock.

**What it does not do.** It reads the one document you name, plus the files that document designates:
a directory is refused with the reason, and there is no bundle mode that decides which files stand in a
handover, which are omitted or which are extra. An export is read with the originals its items name,
and an amendment with the one pack whose whole bytes its own signature designates, and those are the
pairs the option carries rather than a pile it chooses from. The rules that come closest are per
document and were all seen to fire: an export original missing, substituted at the right name, or named
by a path that climbs out of its directory is refused as `EXPORT_ORIGINAL_UNAVAILABLE`,
`EXPORT_DIGEST_MISMATCH` and `EXPORT_BAD_MANIFEST`, a pack whose span crosses an epoch nobody retained
is refused as `PACK_UNKNOWN_KEY`, a pack whose attached material contradicts the references its sealed
receipts name is refused for the one position that contradicts them, under `PACK_ATTACHED_DIGEST_MISMATCH`,
`PACK_ATTACHED_DUPLICATE`, `PACK_ATTACHED_UNNAMED` or `PACK_ATTACHED_UNRESOLVED`, and a receipt outside
its window as `STALE_RECEIPT`. And it never reads the evidence document behind a
receipt's `att.d`: the timestamp is windowed and the document itself is fetched by a client talking to
a deployment.

```bash
node ashaveri.mjs verify-pack pack-well-formed-three-items.cbor \
  --key=E6uO0ed3_zm-Ix32lLu8j5Z9W3eet8q1WHYstU-WCwU
```

That key is the receipt signing key of the published fixtures, TEST ONLY, printed by
`packages/fixtures/data/keys/receipt-key-v1.json` in hex and given here in base64url; the document
names the kid it was sealed under, and the run reports which designation it consulted.

## Attestation collateral

**What the verifier does.** It checks signatures and certificate chains offline, against the roots
bundled in `@ashaveri/attest-core` or the roots you pass it, and it consults no vendor endpoint for
attestation collateral, and that includes an Ashaveri one. The consequence is written down rather
than
smoothed over: with a pinned Intel root, a TDX quote is verified under its attestation key, that key
inside the QE report, and the report under a PCK chain reaching the root, while Intel's TCB Info, the
QE Identity and the TCB CRL go unread; on AMD, the ASK and VCEK are the files you supply and KDS is not
queried; a confidential-computing GPU's chain is verified under the device root you pin, and NVIDIA's
revocation information and reference driver and VBIOS measurements go unread as well. So a platform
that its vendor has since deprecated or revoked still verifies here, which is what
[docs/threat-model.md](docs/threat-model.md) row T12 and section 6 say in the same terms. That is a
property of an offline check and it is deliberate. Which source each bundled root was read from, on
which day, and under which licence class that source published it, is one row each of the anchor
provenance ledger, and [docs/trust-anchors.md](docs/trust-anchors.md) prints those rows beside the
rows for every vendor file this repository tracks. The evidence document reaches a client from the
deployment's own evidence URL, in `strict` mode, and that fetch is to the deployment rather than to
this project.

**The origins beyond the two Intel JSON documents.** `@ashaveri/collateral` names six origins and
reads six. The Intel PCK CRL is read as a DER `CertificateList`, verified under the issuer chain
that arrives in `SGX-PCK-CRL-Issuer-Chain` and pinned to the caller's root; it answers about a
certificate serial inside the list's own `thisUpdate` and `nextUpdate` window, and a list whose
issuer is not the one the requested `ca` scope publishes is refused under
`COLLATERAL_IDENTITY_MISMATCH`. A list this run fetched, whose window covers the moment asked, and
that does not name the serial answers `not-listed`, which is not a statement that the certificate is
trusted; one that stands outside that moment answers `COLLATERAL_WINDOW_CLOSED`, bytes from a store
answer `COLLATERAL_NOT_OBSERVED`, a list that does name the serial is refused as revoked wherever the
moment falls, and an entry whose reason is `removeFromCRL` is refused under
`COLLATERAL_STATUS_UNSUPPORTED` rather than read as a revocation. AMD KDS is read as one chip's VCEK
and the chain answer beside it: the per-chip route answers a DER certificate, the chain route
answers a PEM chain, and the pair is believed by the same primitives that believe a report's own ARK,
ASK and VCEK, under the root the caller pins rather than one that arrived with the answer, so a chain
cannot borrow a trusted name. Which authority signed the certificate is settled by the issuer name
the certificate states rather than by the order the chain arrived in, and a certificate that arrives
with no chain beside it is refused as weighed by nobody rather than read. The product line and the
chip id the certificate states for itself are compared with the ones the question named, because a
true statement about another chip is not an answer about this one. What that reading reaches is
historical: a VCEK says what AMD signed about one chip and until when the certificate it signed
runs, it states no revocation and no vendor word about a level, and AMD's TCB extension is read by
nothing there, so no appraisal of one answers that a chip is trusted or that its key stands for a
particular firmware. The two NVIDIA origins are read as far as their answers reach. NVIDIA's OCSP
responder is asked by POST with a DER question written from the certificate and the issuer a caller
names, and its answer is believed under that issuer, walked to a root the caller pins, and read for the
one certificate it speaks about: the standing the responder stated, the instant it states it signed, and
the span from its own `thisUpdate` to its own `nextUpdate`. An answer this run asked inside that span is
current knowledge about that certificate's revocation standing and about nothing else; bytes kept from an
earlier run carry a historical reach and are answered as unobserved; a standing the responder gave as
revoked outranks a closed window and carries the instant the answer states it took effect; and a standing
this package has no rule for is absence rather than a verdict. A certificate that is not revoked is not a
statement that the platform carrying it is trusted. NVIDIA's RIM service answers a JSON wrapper, and
`readRimManifest` weighs that: the manifest bytes against the digest the same body names for them, the
manifest id against the one the question asked for, and the format name against the three the vendor's
reference states. A `TCG` manifest is then read as the signed document it is: the SHA-384 digest of the
canonicalized whole document with its `ds:Signature` element removed, the ECDSA-P384 signature over the
canonicalized `ds:SignedInfo`, and the chain inside `ds:KeyInfo` walked to a root the caller pins, and the
read carries the digest of that pinned root beside the tag identity the document states for itself. A `CORIM`
or `GENERIC` manifest comes back with that wrapper read beside the sentence that no rule for its shape is
stated here, and a chain that ends at a self-signed name the question pinned nothing for is answered as a root
nobody pinned rather than as a signature that failed. What no RIM reading gives is a verdict, a window, an
expiry drawn from `last_updated`, a revocation standing or a cache rule, and the tag identity is the name a
publisher gives its own document rather than the handle the route is addressed by, so a caller that needs to
bind a manifest to a product reads what the document states about itself. No vendor-service bytes are
committed, because a service's output travels as a reference and a certificate a platform produced
travels as bytes its caller supplies; the answers both readers weigh are handed to them by a transport
the caller injects, and every fixture is written by a generator inside the test tree.
The hosts, routes and answer shapes this package declares are copied from what the vendors publish,
not recorded from an answer observed here, and no collateral reading here is a hardware pass.

**The planned collateral service.** This project will run a service publishing exactly
the collateral named above: the TCB info, the QE identity and the revocation status, and the reference
measurements a device verdict needs, all fetched from Intel's, AMD's and NVIDIA's own endpoints and
republished, offered as a convenience and as a second source. Nothing of it exists: no endpoint
runs, and nothing a shipped command does asks one, because the fetching code is a call a caller
makes rather than a step any path here takes. Three things accompany it. A deployer who declines the
service gives up nothing, because a feed is a second source and not a precondition, and no verdict a
third party can reach depends on an Ashaveri service existing; the fetching code and the defaults it
fetches under are published here in source, because fetching collateral that can change a verdict is
itself something a verdict reads; and an unreachable or unanswered feed has to be reported as
freshness unknown and refused rather than pass a check it did not perform. That refusal, and every
other answer the collateral package gives, is tabulated under `CollateralErrorCode` in
[docs/error-codes.md](docs/error-codes.md), including
the ones naming a status the vendor no longer stands behind and a window that had closed. The answers a
shipped command gives are reached by weighing material a caller hands over rather than by asking an
origin, and weighing answers only for material of the envelope the origin's declaration decodes. Intel's
documents present their certificates in a header beside the body, so a pack states a signed reference per
held slot and material handed in beside its chain digest is weighed rather than refused at the envelope;
[docs/pack-v1.md](docs/pack-v1.md) states what a reference answers for, and what a reader that reaches
nothing is told instead. None of it reaches an attestation verdict. `ashaveri verify` consults no vendor
endpoint and no attached material, so a quote verified under a pinned root still says nothing about
whether that vendor stands behind the platform.

**What stays the deployer's if the service is declined.** The freshness judgement, entirely, and
on the same terms whether or not the service exists. Either source the collateral directly, from
Intel's provisioning certification endpoints, AMD's KDS and NVIDIA's revocation and reference
measurements, and hand it to the verifier through its own options, or accept the documented residual
risk in [docs/threat-model.md](docs/threat-model.md) and say so plainly in your own deployment's
documentation. A pinned root answers who signed something. It answers nothing about whether the
platform behind that signature is still trusted by its vendor, and this repository's documents are
written so that a deployer finds that out by reading them rather than by being attacked.

## License

Code is licensed under [Apache-2.0](LICENSE). The golden conformance vectors in `@ashaveri/fixtures` are dedicated to the public domain under [CC0-1.0](packages/fixtures/LICENSE), so downstream reimplementations can embed them without attribution obligations.

What this repository keeps public, and the one rule that decides it, is
[CONTRIBUTING.md § What stays open, and what does not](CONTRIBUTING.md#what-stays-open-and-what-does-not).
The same page states this repository's patent and design position under the heading
[Patents and designs](CONTRIBUTING.md#patents-and-designs), and the scope it states is what this
repository publishes: over that material it claims none, and it asks nothing of anybody who builds a
verifier, a reimplementation, a marking detector or a deployment from these sources.
