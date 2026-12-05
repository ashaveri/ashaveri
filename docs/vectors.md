# Conformance vectors

Status: current for format versions 1 and 2. The payload has two versions: the older states seventeen
members, and the newer states those same seventeen with `enc` beside them, which is the one member the
newer number exists for.
The seventeen are
the twelve every receipt has always carried, the metering of a call's tokens, the marking member, the
disclosure of a stamped instant, the anchor of an appraisal context, and the item list of a response.
The rows under
`data/receipts/` each carry the document its own `v` member claims, and which versions the
rows name and how many of them state no column at all is the arithmetic of the tests and the business of
the manifest's own `layout` block, not this sentence's. `data/manifest.json` states beside each row the
answer a reader owes it. The files named here are the
contract a
reimplementation is measured against, and this document says what each one states, how to consume it,
and what a disagreement means. The formats themselves are specified in
[receipt-spec.md](receipt-spec.md), [access-control.md](access-control.md) and the CDDL; a vector
never overrides a specification, and where the two appear to disagree that is a defect to report.

Everything published here is machine-generated from the TypeScript implementation, in JSON, one
file per suite, each carrying its own `version`. Nothing is hand-edited: every digest, key and frame
in these files is what the code produced, so a file records behaviour rather than somebody's
description of it. `@ashaveri/fixtures` holds them, and its loaders are the reference reading of
each shape.

## The suites

| Suite | File | What it pins | Version field |
|---|---|---|---|
| Receipt fixtures | `packages/fixtures/data/manifest.json` and `data/receipts/` | The COSE_Sign1 envelope, the payload field set of each version a row states, the response bytes and items a document attests, and the verdict a decoder owes each file | `version` in `manifest.json`, which is the manifest's own format version |
| Proof of possession | `packages/fixtures/data/pop-v1.json` | The signing string, the `Authorization` header built over it, and the signature that header carries | `version: 1` |
| Request digest | `packages/fixtures/data/req-v1.json` | The `req` a receipt claims, over exact request bytes | `version: 1` |
| Response digest | `packages/fixtures/data/res-v1.json` | The `res` a receipt claims, over exact response bytes including framing | `version: 1` |
| Marked region | `packages/fixtures/data/marking-v1.json` | The span inside a response that `mk.d` digests, in both shapes, and what a reader owes a response carrying too few, too many, or not the attested one | `version: 1` |
| Disclosure record | `packages/fixtures/data/disclosure-record-v1.json` | The record beside the marking region: the layout its strict reader reads, the duty pointers it enumerates, the limits sentence every record states verbatim, and the transformation outcomes measured over the published buffered completion, with unsupported transformations recorded as untested. The rows state the fixture completion the marking suite publishes; `rule.realContentPath` beside them states one recorded run of that same completion through real applications (Google Chrome rendering and PDF export, poppler pdftotext and Artifex Ghostscript text export, Tesseract OCR over a Ghostscript raster, and a curl fetch of the served body) with the bytes each stage produced and the application and version that wrote them, and a stage the run could not reach is recorded without an outcome | `version: 1` |
| Hold record | `packages/fixtures/data/hold-v1.json` | The hold record beside the receipts it asks to be kept: the layout its strict reader reads, one edit of the writer's own bytes per refusal, the answers the three shipped consultation doors give the calls these rows state, the authored-text bound measured at the unit either side of the ceiling, and the one record two doors answer differently because the erasure arm declines to weigh the window; the record carries no signature, the family publishes no key material, and every row but the one that tests the label vocabulary carries `prov: fixture` | `version: 1` |
| Incident preservation bundle | `packages/fixtures/data/incident-bundle-v1.json` | The incident preservation bundle beside the hold record it designates and the receipts that attest the material: the layout its strict reader reads, the bound and asserted fields the layout keeps apart, the pointer registry it enumerates, the limits sentence every record states verbatim, the floor arithmetic its layout door recomputes rather than believes, measured at the day and the unit either side of both bounds, the verification cases replayed beside the hold bytes each case designates including the mutation pair that witnesses the split and the two refusals that name which document the reader was handed, and both records riding inline items of the export the export family publishes for its honest anchored run; the designated hold is the row `hold-v1.json#hold-fixture-v1`, every record is labeled fixture, and the floor is a pointer for counsel rather than a conclusion about a provision | `version: 1` |
| Model inventory | `packages/fixtures/data/model-inventory-v1.json` | The inventory record beside the receipts and the signed deployment manifest: the layout its strict reader reads, the bound and asserted fields the layout keeps apart, the pointer registry it enumerates, the limits sentence every record states verbatim, the bound cases replayed beside the manifest bytes each record designates including the mutation pair that witnesses the split, the Australia APP 1.7-1.9 automated-decision extract as a fixture row whose scope states the enacted periods transcribed from the corpus cut the appSource block names with its measured digests, and the record riding one inline item of the published export contract; the fixture deployment is the one the published receipt family came from, and the extract is labeled fixture | `version: 1` |
| Receipt store chain | `packages/fixtures/data/chain-v1.json` | The record frames a gateway writes to `receipts.log`, the state a reader derives from them, and what it refuses | `version: 1` |
| Technical export | `packages/fixtures/data/export-v1.json` | Whole export documents, the arguments a reader is handed beside each one, and the verdict a conforming reader owes it | `version: 1` |
| Sealed deployment manifest | `packages/fixtures/data/manifest-v1.json` | Deployment manifests in both shapes a deployment serves, the signing keys a reader designates beside them, and the verdict the client path owes each; the family states two deployments, and the rows stating the one the published receipts came from are `paired-with-the-published-receipt-family` and `protected-content-type-of-a-receipt` | `version: 1` |
| Evidence pack | `packages/fixtures/data/pack-v1.json` | Whole packs in the shapes a deployment hands them over in, the keys a reader designates beside each one, and the verdict the shipped pack reader owes: run and window reported apart, the references a pack signs for the material its sealed receipts name and one accepted pack carrying a served body beside the header that arrived with it, and an honest pack whose stamps run against its links accepted with a finding | `version: 1` |
| Redaction manifest | `packages/fixtures/data/redaction-v1.json` | Redaction manifests each beside the pack they are checked against, the verdict the shipped redaction reader owes the pair, and what `ashaveri verify-handover` answers for the same pair on every row: the chain over the survivors published apart from the pack's own head, a redaction pointed at a pack the reader lacks refused, and the three wrong constructions of a survivor chain refused by recomputation | `version: 1` |
| Destruction receipt | `packages/fixtures/data/destruction-receipt-v1.json` | 34 cases: 4 acceptances and 30 refusals, including 2 writer-only cases. Each document carries independent verification inputs and structural and verifying verdicts. Refusals include an unstated copy class, overreach, signer equality, malformed CBOR, empty or over-2048-byte UTF-8 states, and a corrupted signature under the correct key | `version: 1` |
| Epoch inventory | `packages/fixtures/data/epoch-inventory-v1.json` | Whole sealed inventories and the verdict the two shipped inventory readers owe each one: the envelope, the header, the key, the reading of a JSON payload, the arithmetic a reader recomputes over a run of packs, and the names each row of the two folded lists points at, with a refusal for every claim the reader recomputes over the run and answers from it, which is the windows meeting end to start, including one entry whose own two figures do not run forwards, the window, the two chain endpoints beside the run that begins and ends them, the claim each folded list states beside it, and every guard of both lists, and with the acceptances a reviewer would otherwise read as faults | `version: 1` |
| Capture record | `packages/fixtures/data/capture-v1.json` | Whole capture records and the answer the two published capture entry points give each one: one evidence document's exact original bytes held as they arrived beside the context stated with them, a signature re-framed by a second encoder refused as bytes rather than accepted as an equivalent, a context member left unmentioned refused rather than read as an absence, and a digest that is not the digest of the bytes beside it | `version: 1` |
| Import envelope | `packages/fixtures/data/import-v1.json` | Whole envelopes and the answer the published reader gives each one: one synthetic provider export's exact bytes held as they arrived beside the derived representation the shipped normalization produced from them with its label, its transformation and the basis it rests on, the deterministic report of every position the rules do not read and every position they read that the export states nothing at, a second intake of one export keyed to the same record as the first, and the refusals in between | `version: 1` |
| Retention assessment | `packages/fixtures/data/retention-assessment-v1.json` | Whole assessment documents and the outcome the published reading computes for each one: the declared scope with a head an independent party pinned and a customer-held checkpoint schedule, the observed intake runs and acknowledgments, the checkpoint receipts, the observed head, explicit gaps, duplicates, rollbacks and suffix loss, and the three outcomes a reader replays, including a span-only input the old span rule would have called met and a covered period that genuinely reaches met | `version: 1` |
| Challenge binding | `packages/fixtures/data/challenge-v1.json` | The pre-image each `enc` arm of a version 2 receipt builds and the digest it hashes to, both read out of the two receipts the manifest publishes: the plain arm folding `nce` and `req` into 48 bytes, the session arm folding `enc.pk` and that key's identifier between them into 112, and four refusals beside them: the session document weighed as though its arm named no key, the plain document weighed with the attestation digest put where a key would go, the same four members concatenated request-last, and the session composite with the identifier left out, which is the value this rule shipped before the identifier joined it. The order is published as bytes as well as named, because a second implementation can agree on every member and width and still fold them the other way round. What the family does not pin is the platform's seal over a composite: no captured report data in this repository carries one, because those bytes are fixed by the signature over them, so the second capture is stated as an owed thing in `layout.owedPlatformCapture` rather than left for a reader to infer | `version: 1` |

`pop-v1.json`, `req-v1.json`, `res-v1.json`, `marking-v1.json`, `disclosure-record-v1.json`, `hold-v1.json`, `incident-bundle-v1.json`, `model-inventory-v1.json`, `chain-v1.json`, `export-v1.json`,
`manifest-v1.json`, `pack-v1.json`, `redaction-v1.json`, `destruction-receipt-v1.json`, `epoch-inventory-v1.json`, `capture-v1.json`,
`import-v1.json`, `retention-assessment-v1.json` and `challenge-v1.json` each carry a
`description` stating their rule in prose, and the digest, marked-region, disclosure-record, hold, incident-bundle, model-inventory, chain, export,
sealed-manifest, pack, redaction, destruction-receipt, inventory, capture, import, retention-assessment and challenge suites carry a `rule`
or `layout` block naming the fields,
and the widths and the byte order where a suite pins a byte layout, so a reader never has to guess what an
array of hex is standing for. The manifest carries no `description`, because it lists the receipt fixtures
rather than stating a rule of its own, and it does carry a `layout` block naming the columns its rows
state, the reader each of its two verdicts belongs to, and the encodings the columns are spelled in; what
the fixtures themselves are for is written in [receipt-spec.md](receipt-spec.md).

## How to consume a suite

Read the file, and refuse a `version` you do not implement rather than reading it as your own: that
is the whole compatibility contract of this format, and it applies to these files as much as to a
receipt. Then, per vector: decode the published inputs, run your implementation over them, and
compare bytes rather than renderings. Two encodings appear throughout, matching the precedent set by
`pop-v1.json`: byte strings are unpadded base64url, digests and fixed-width fields are lowercase hex.
Report a failure by vector name, because a suite fails in one place for a reason that is usually
specific to that case.

- **Receipt fixtures.** Read `manifest.json`, and for each entry take the `.cbor` bytes, check their
  sha256 against `digestSha256`, decode them, and give the decoder the published key from
  `data/keys/receipt-key-v1.json` at the timestamp the entry's own payload carries. `expected` states the
  verdict that reading owes: `verify-ok`, or the error code a refusal has to answer with, and `keyless`
  states what the same bytes answer for a reader holding no key at all. The five entries this suite began
  with state no column beyond `expected` and the response bytes their documents digest; every row added
  since names the payload version its bytes
  claim in `v`, the marking setting its response came off in `marking`, the response bytes themselves, and
  the item list as the shipped reader of a response body gives them, and a row whose document carries `enc`
  states which arm of it its bytes hold, the key in unpadded base64url only on the arm that names one, and a
  row whose metering is not the pair every other row takes from the generator states its two figures in `tok`
  as the document holds them, so an unreported figure is a published value rather than a column no row spells.
  Which versions those rows name, and
  how many of them state none, is the `layout` block's business and the tests' arithmetic, not this
  sentence's. Every row states its response bytes because every payload this format reads names a
  marking, and the region a marking attests is read out of the response rather than out of the document:
  a row that published no body would be a row no client path could be run over. The marked entry's `res` and `mk.d` are digests
  of the same bytes the marked-region suite publishes as `buffered-member`, so one response is read
  out of two files and a generator that drifted on either side disagrees here. Decoding that entry
  does not check its mark (no `.cbor` file carries the response), which is what the marked-region
  suite is for; a row that states its response bytes states the mark check too, because those bytes are
  published beside the document that digests them. An entry whose verdict is a refusal names in
  `fault.at` the position the shipped reader quotes when it answers those bytes, which is what makes the
  row about one member rather than about a document nobody could read. Two entries are deliberately not
  valid and predate the column: one signature is broken, one payload carries a measurement of a width its
  `tee` kind cannot hold, and a decoder that accepts either has not implemented the rule the accepted
  rows test.
- **Proof of possession.** Rebuild the signing string from the published fields, verify the signature
  in `authorization` against `key.publicKeyHex`, and check the header parses to the same three
  components. The private half is published too, so a port can produce the signatures itself rather
  than only checking them. The fixed `ts` these vectors carry is a reproducibility value and sits
  outside any freshness window, which the file states: check the signature, not the clock. `refusals`
  are near misses built out of the vectors above rather than junk: a header with two characters taken
  off its signature, one opening on a scheme token that names another version, and a nonce one byte
  narrow. Each states which shipped step answers it, the signer before a header exists or the parser
  after one does, and the code that step throws.
- **Request digest.** For each vector, hash `bodyBase64Url` and compare to `reqHex`. The set is
  chosen where ports go wrong: an empty body, a body whose content is multi-byte, a body carrying
  escape sequences, and a pair of bodies that parse to the same JSON object and still differ in
  `req`. The `req` of the completion body here is also the digest `pop-v1.json` puts in that
  request's signing string, so the two files check each other. `refusals` are the same bytes read the
  wrong way round: each row names one vector whose body a client holds and another whose digest is
  signed into the receipt beside it, and the code a client owes that pair is `REQUEST_HASH_MISMATCH`.
  Two bodies that a JSON reader cannot tell apart are what the first of those rows is made of, and a
  request differing from another by one member is the second.
- **Response digest.** Concatenate `chunksBase64Url` in order, or take `responseBase64Url`, which the
  file states is the same byte string, hash it, and compare to `resHex`. Then, if you can: serve
  those bytes from a gateway of your own and read the digest out of the receipt it signs. The framing
  is inside the hash, so a streamed vector's bytes carry every `data:` prefix, every blank-line
  separator and the terminating `data: [DONE]` line. Two entries exist to make that checkable rather
  than asserted: the same payload text with and without its framing, two byte strings and two
  digests, and a pair of entries whose bytes are identical but whose write boundaries fall inside a
  multi-byte character, which carry one digest because the digest is of the stream. `refusals` publish
  the two ways that goes wrong against a signed receipt: a framed stream presented to a document
  attesting its payloads stripped of their framing, and a body presented to one attesting it without
  its last byte. Both answer `RESPONSE_HASH_MISMATCH`, and each row also states that the other body,
  the one the receipt does attest, is accepted.
- **Marked region.** For each vector, take `responseBase64Url` as the bytes a client holds, run your
  own reading of the rule for the label in `sch`, and compare what you locate against
  `foundRegionBase64Url`, which is `null` exactly where the published rule finds no single region, and
  is not the same thing as the empty region a `none` receipt names. Then hash what you found and compare
  to `dHex`. Two spans are published on purpose: `attestedRegionBase64Url` is the one whose digest the
  receipt carries, and `foundRegionBase64Url` is the one a reader locates in the bytes. They are equal
  for the cases that pass and differ, in one direction or the other, for every case that refuses. The
  suite is where the `exactly one` half of the rule is checkable: a port that resolves a response
  carrying the shape twice by taking the first match, or the last, or the longest, fails here and cannot
  fail anywhere else, because no other artifact in this repository states which it should have done.
  Each row also carries `client.receiptBase64Url`: a document issued under the published fixture key
  over exactly that response, with `res` the digest of the whole bytes and `mk.d` the digest of the
  span the row attests. That makes `expected` a verdict a client owes rather than only a reading of the
  rule, and it is how `MARK_MISMATCH` is reached at all. The marking check runs after the response
  digest is recomputed, so a row whose bytes do not hash to the digest its document claims cannot be
  refused for its mark; every refusing row here is bytes that do, holding a span that does not. The
  `buffered-member` document is byte for byte the committed `receipt-marked-v1.cbor`.
- **Disclosure record.** Decode `recordBase64Url` and hand the bytes to your reader for the layout's
  answer: `verify-ok`, or the code the row names. The accepted rows are the shipped writer's own bytes,
  so writing the parsed record back in the layout's member order reproduces them. The `rule` block
  names the duty pointers and their citations, the limits sentence every record states verbatim, and
  the content path the transformation outcomes were measured over: `rule.contentPath.responseBase64Url`
  is the response, and each implemented transformation's outcome is what your own reading of the
  extraction rule locates after that transformation, which is the region's survival and not the
  digest's agreement. A transformation the roster marks unimplemented is recorded as `untested` rather
  than omitted. The content path that roster speaks of is the fixture completion
  `marking-v1.json#buffered-member`, and the applications that carried the same completion are recorded
  beside it in `rule.realContentPath`: each stage states the bytes its application produced, the
  application and version that wrote them, and the outcome your own reading of the extraction rule gives
  those bytes, so a stage's verdict is something you re-derive rather than a word to take on trust. What
  the recorded run answered is that the fetched copy still carries exactly one region and that the
  rendered document, the exported PDF, the text taken out of it by either application, and the text read
  off a raster of the page by an optical engine carry none. A stage publishing no bytes is a step the run
  could not reach and states no outcome, and the harness that wrote the observation,
  `packages/fixtures/scripts/disclosure-content-path-capture.ts`, refuses to write one whose applications
  are absent.
- **Hold record.** Decode `recordBase64Url` and hand the bytes to `parseHoldRecord` for the layout's
  answer: `verify-ok`, or the code the row names. The accepted rows are the shipped writer's own bytes, so
  `holdRecordBytes` of the record each one parses to reproduces them at the `recordByteLength` the row
  states beside them. The `consultations` rows are the other half of the family, each handing the holds as
  `holdsBase64Url` beside the call the door is asked to answer, and they are read by the
  three doors the format package ships rather than by one reader: `refuseErasureUnderHold` takes the list
  of holds, a credential and an instant and states `verify-ok` or `HOLD_ERASURE_REFUSED`, `holdActiveAt`
  takes one record and an instant and states `active` or `inactive`, and `holdCoversStamp` takes one
  record, the stamp of a record and the instant it is weighed at and states `covers` or `does-not-cover`.
  A non-refusal answer is a word rather than a code, because a reach is neither accepted nor refused. The
  record carries no signature and this family publishes no key material, so what a port weighs is the
  layout, the window and the authored-text bound; whether the material a hold covers is complete at its
  source, and whether a matter calls for a hold at all, are a deployment's own and no row settles them.
- **Store chain.** Each scenario states the writes it performed and the file they produced. Either
  reproduce it with your writer and compare the image byte for byte, or read the published image with
  your reader and compare what you derive (the head, the served set, the retention window and the
  chain state) against what the file states. The `records` table beside each image decomposes it
  into fields with their offsets. Each row states the byte its frame starts at and that frame's
  whole length, so a difference localizes to a width, an endianness or a coverage rule rather than
  to a whole file. `refusals` are images a reader objects to: one bit flipped in a payload, a record
  lifted out of the middle, a retirement written behind a receipt, and a frame lying about its
  length, which are bytes no writer produced. Two more show the rule that one log holds receipt
  records of one kind, and both are bytes a store did seal: an unbounded file with one bounded record
  appended behind it, refused for that appended record, and a published unbounded file untouched and
  read whole by a store configured for the bounded kind, refused for its first record. A refusal row
  states the receipt kind its opening writes wherever that is not the receipt kind, because a
  disagreement between a file and a configuration is not reproducible without the configuration. Each
  carries the refusal the reader gave, and your reader has to refuse them too. Two members of a
  refusal row carry different weight. `code` is contract: your reader has to refuse that image, and it
  has to answer with that code. `message` is illustrative: it is the shipped reader's own wording,
  published so a refusal can be read against the rule that raised it, and your sentence may differ
  while your code may not. The wording is not free inside this repository either, because the chain
  suite compares each published `message` whole, in the per-row cases named `is refused the way the
  file states` in `packages/fixtures/test/chain-vectors.test.ts`. That comparison is why a refusal
  sentence the reader changes moves the published bytes instead of sitting unnoticed in the source,
  and why the moved bytes are what the code produced rather than prose somebody typed. A port that
  read `message` as a contract loses no behaviour when one of those strings moves: the `code`, the
  image, the record and the byte it stops at, and the configuration the row names, are all published
  unchanged, so the difference is wording, and `What a mismatch means` settles wording as it settles
  the rest of a disagreement here. `tails` states an append that never finished, which is the
  one case a reader repairs rather than refuses.
- **Technical export.** Decode the base64url document, hand your reader the arguments the case's `read`
  block states, which are the companion bytes it was given, the endpoints it already holds, and the key it
  used, and compare the answer with `verdict`: `verify-ok`, or the code the refusal has to answer with. Where
  the case states `item`, `outcome` or `walk`, the refusal has to name that item and the pass has to report
  that arm and that order. A case whose `read` block names no companion is read with none, which is what makes
  the missing-file answer separate from a digest disagreement. `crossReading` is the pair that keeps the two
  containers apart: an export manifest given to the pack layout, and a pack document given to the export
  reader.
- **Sealed deployment manifest.** Decode `documentBase64Url` and hand it to your reader with the keys the row's
  `read.designates` lists, which are the manifest signing keys a client holds: an id and the public half pinned
  under it, and a row naming none is the state where the reader designates nothing. Compare the answer with
  `verdict`. Where a row states `authentication`, those fields have to be what the reader reports and
  `advisory` says whether it hands over a reason as well; `parsed` states the whole document as the reader's own
  parser leaves it, and `dropped` names members that must appear nowhere in it. `seal` is the same bytes given to
  the envelope reader alone, verified under the key their own header names, and it is published beside
  `verdict` because the two layers refuse for different reasons: a row whose `seal` is `verify-ok` and whose
  `verdict` is a refusal shows a document a reader would not attribute rather than one that moved. `claims` are
  receipt epoch claims, stated as the shipped rule takes them and adjudicated against that row's parsed
  document. The `reveal` block of the first row carries the protected header, the payload bytes, the signature
  and the `Sig_structure` rebuilt from them, so a port can compare its framing without this repository's
  writer.
  One row, `paired-with-the-published-receipt-family`, is the manifest of the deployment the published
  receipts came from, and nothing about it is a second spelling of those receipts' values: its issuer,
  instance, epoch, environment kind, measurement and single `models[]` row are the members of
  `data/receipts/receipt-buffered-v1.json`, the `keys[]` entry is the kid that document's protected header
  names with the public half `data/keys/receipt-key-v1.json` publishes, and its `verdict`,
  `authentication`, `parsed` and `claims` are what `readDeploymentManifest` and `adjudicateReceiptEpoch`
  answered over those bytes. It is the document beside which `ashaveri verify-receipt` weighs a published
  receipt's `wts` and answers `verify-ok`; hand the same receipt beside the manifest of the row
  `sealed-under-designated-key`, the mock document
  `packages/cli/test/published-pair-at-the-command-edge.test.ts` runs it against, and the answer is
  `MODEL_UNDECLARED`, which is two deployments disagreeing rather than a check failing.
- **Evidence pack.** Decode `documentBase64Url` and hand it to your reader with the designation the row's `read`
  block states: `pinned` is the one key a caller holds, which answers the envelope and every receipt inside the
  container, `retained` is the set a resolver answers from, one key per kid, which is how the row whose span
  crosses a key rotation is read, and a row stating neither is the call that designated nothing. Compare the
  answer with `verdict`, and compare `structural` with what your reader says about the same bytes before it has
  accepted a signature: a row that is `verify-ok` there and a refusal here is refusing about a key or a signature,
  not about a manifest that contradicts itself. Where a row states `walk`, your reader has to reach that run, in
  the order the `prev` links fix it and not the order the array carried it; where it states `ordering`, those are
  the steps where the stamps disagree with the links, and a conforming reader reports them and accepts the pack.
  `records` and `attachedRecords` in the `layout` block give the predecessor and the record digest of each item of
  the two runs the suite frames, the honest run whose every slot of every sealed receipt states an absence and the
  run whose held slots name material the pack carries, and `framingRule` states which row each table sits beside and
  that both are read out of the sealed bytes of that row. A table is the pack's own reading of the framing `chain-v1.json` publishes for
  a store file, published for the runs a reader is handed whole so that an `itm` entry's digest has a stated answer
  beside it rather than only the bytes in the row. `attached` is the material a pack holds beside the
  references its sealed receipts name: recompute every stated digest from the bytes beside it, and resolve each
  `held` slot of each receipt inside the container against the reference that names it, so a reader holding a pack
  answers a slot without reaching a vendor endpoint. One accepted row fills that arm: `custody-served-weighed` attaches
  a served body beside the issuer-chain header that arrived with it, both made by the fixture vendor this repository
  generates and signed by keys read off labels, so a port that writes that vendor's root to a file can weigh the pair
  its reference names rather than only check a structure wrapped around bytes nothing can open. Every other accepted
  row attaches nothing and is whole, which is the shape no path a deployment runs departs from.
  `custodyRule` in the `layout` block states the whole of it,
  including the two ceilings and the requirement that the list and the slots speak of the same material: an entry
  misstating its own bytes, one digest at two positions, an entry no held slot names and a slot no entry hashes to
  are each refused, and each refusal names the position it found. A slot that states an absence names no digest and
  owes no bytes, so a pack carrying nothing beside receipts that took nothing in is accepted rather than short.
- **Redaction manifest.** Decode `documentBase64Url`, hand your reader the pack in `packBase64Url` beside the
  designation the row's `read` block states, and compare the answer with `verdict`. A row stating no pack is the
  reader that was handed one document of the pair and has to refuse it rather than accept the statement on its own
  word. Recompute `packBase64Url`'s sha256 and compare it with the manifest's `pack` member: the designation is a
  digest of the pack's whole bytes, and a reader that resolved a name instead has not checked which pack the
  removal was stated about. Where a row states `survivors`, your reader has to reach that run in the order the
  pack's `prev` links fix it, having dropped the named records; `reducedHex` is the head of the chain over those
  survivors, relinked from the pack's own anchor by the framing section 5.2 states, and `originalHeadHex` is the
  pack's signed head. The last two are never equal on an accepted row, and a reader that reports one number where
  the other belongs has merged two findings this suite publishes apart. `run` and `records` in the `layout` block
  give each record's predecessor in the pack, the predecessor the reduced chain used instead, and the digest that
  came out, so the construction is checkable against the pack's bytes rather than restated from a writer.
  A row may also state `holdsBase64Url`: the hold records handed to your reader as the bytes its hold
  consultation takes, in the order the call hands them. A row stating no such column hands nothing at all, and a
  row stating an empty list states that same call in words. Three rows read one manifest against those options
  and publish the consultation's answer: a refusal where a handed hold is in force at the instant the removal
  was stated and its window reaches the removed record's own stamp, an acceptance where the window opens one
  second past that stamp, and an acceptance where nothing is handed. The verdicts of those rows come from the
  shipped reader as every other verdict here does, so the arm is testable from this file rather than only from
  this repository's code.
  Each row states its fact at two entry points and the file gives both answers. `verdict` and `structural` are the
  library's, and `verdict` carries the code the format names for the fault, because the reader is where the
  format's rules live. `command` is what `ashaveri verify-handover` answers over the same bytes and the same pack,
  and it is published because a command line and a library call do not always meet a fault at the same step. This
  tool files every `--key` under the id its own bytes hash to, which is the only designation a command line can
  make: it cannot hand a reader one key to answer for every document in the pair, so a document naming another kid
  meets a set holding nothing for it, and it reads label 3 and chooses a reader before a redaction reader is
  consulted, so it can state the same fact one step earlier with the code the classification already uses.
  `command: null` says the command says what `verdict` says, exiting 0 on an accepted row and 1 on a refusal.
  Seven rows carry an object instead, counting them out of the published `command` member, and none of them is
  the tool disagreeing with the library.
  `rotation-read-with-one-pinned-key` and `sealed-under-another-deployment-key` are the two where the row pins one
  key for the whole pair while a document inside that pair names a different kid, which a set matched on each kid
  answers as a kid nothing designates rather than as the receipt's or the envelope's own refusal.
  `no-designation-at-all` is the call that handed no key, which this tool refuses as the gap in the call with exit
  2, naming it `usage`. That word is the name this tool gives the exit a refused call leaves, and not a member of
  any `*ErrorCode` union that `docs/error-codes.md` lists. `protected-content-type-of-a-pack` and
  `protected-content-type-of-a-receipt` are documents wearing
  another container's type, which the dispatch answers by running that container's reader, so `PACK_BAD_MANIFEST`
  and `BAD_PAYLOAD` rather than the header refusal the redaction reader would give. And
  `protected-kid-of-another-width` and `document-truncated-mid-envelope` are refused by the classification on the
  envelope, `BAD_PROTECTED_HEADER` and `MALFORMED_CBOR`, before a reader of either kind is chosen. The 46 rows
  `redaction-v1.json` publishes are replayed through this path by `packages/cli/test/verify-handover.test.ts`,
  which reads the expected answers out of this member rather than keeping a table of its own. That count, and
  the seven above it, are counts of the published rows which
  `packages/fixtures/test/redaction-vectors.test.ts` takes out of them rather than restating them here.

- **Destruction receipt.** Decode `documentBase64Url` and compare the structural reader's answer with
  `structural`. Verification uses only the required `verification` object: `key` selects a role from
  `layout.signingKeys`, or is `null` for no key; `objectBase64Url` is the optional designated object, with
  `null` meaning not handed. Derive test keys from the published labels as `signingKeyFromSeed(sha256(UTF8(label)))`.
  Compare the verifying answer with `expected`; never use that verdict to choose invocation arguments.
  The two writer-only rows omit document bytes and set `verification: null`. The signature-corruption row
  is structurally valid but must answer `INVALID_SIGNATURE` with the correct key. Retained object bytes
  can coexist with a claimed store destruction; a valid signature proves neither erasure nor chronology.
- **Epoch inventory.** Decode `documentBase64Url` and hand it to your reader with the designation the row's
  `read` block states: `pinned` is the one key a caller holds, which answers whatever kid the header names,
  `retained` is the set a resolver answers from, one public half per kid, and a row stating neither is the call
  that designated nothing. A row may also state `read.presence`, which is not about a key: the run's retention
  artifacts as the bytes that sit on the volume, in the order the call hands them, and the reader folds from them
  the interval across which the store reported holding the appraisal context. Hand them and you get that reading;
  hand nothing and you get the reading of the document alone, which is what makes a row
  that is `verify-ok` under one call and a refusal under the other a statement about the pair of inputs rather
  than about the bytes. Two of those rows read one document both ways, and the rows publish the same `verdict` for
  two different calls: the fold's interval is the reader's outcome rather than a published column. The artifacts a
  fold is handed are whole manifests written by the retention writer, each filed under a name the run states for
  it, which need not be the layout the manifest inside carries (the document is read through its own `v`, and the
  suite publishes both pairings), and only the version two layout carries
  the block naming held digests: one row hands a directory of the other and is refused by a reader that finds no
  digest to attest a period with, which is the reading a complete directory of that layout owes and not a shortage
  of files. At the command edge the same artifacts are what `--retention-dir <directory>` resolves, one file per
  entry, out of the `retention` path the sealed entry itself states. Compare the answer with `verdict`, and compare `structural` with what your reader
  says about the same bytes before it has accepted a signature: a row that is `verify-ok` there and a refusal
  here is refusing about a key, a signature or the arithmetic over a run, and not about a document that
  contradicts itself. Where a row states `readback`, those are the figures a reader has to hand back as well:
  `runFiles` is the run in the order the entries' own figures put them, which is not necessarily the order
  `statedFiles` arrived in, because position in `packs` carries no claim. Two rows state an `edit` block: the
  same span of the honest document's text replaced with a longer run label, which is the pair differing by one
  byte at one position, one accepted and one refused. Every refusing row carries the sentence this reader gave,
  and a conforming port owes the same code while its wording may differ.
- **Epoch inventory refusals are near misses at two sites.** The two lists a run folds, `chain.breaks` and
  `duty.short`, are guarded apart rather than by one routine, so each fault a list can carry is stated at both
  sites and a refusing row names its site and the guard of that site it reaches: a claim of continuity or of
  carrying contradicted by the list beside it, a list longer than the arithmetic, a list shorter than it, two
  rows naming one pack while another is named nowhere, a row about a pack the run does not hold, a row naming
  a pack the run holds whose own figures carry no such finding, and a row of the right name whose own two
  digests or four figures are not the pair's or the pack's. The lists are keyed by the pack each row names,
  which is why the two rows stating a reversed list are acceptances, and the refusal rows beside them are
  what prove the keying is live rather than absent.
- **Capture record.** A capture record is a JSON document and it is published inline, as the object the reader is
  handed, because a capture's claim about bytes lives inside its members rather than in the spelling of the document
  holding them. Hand the record to `parseCaptureRecord` for the layout's answer and to `assessCapture` for the
  reading's, beside the caller's own pins, its own pinned roots and the clock the row's `read` block states, and
  compare what comes back with the row. `capture-v1.json` publishes 20 accepted rows and 39 refusals, and 8 of the
  refusals state one fact a held collateral slot leaves out, one per member, each naming the member it found missing.
  Where a refused row states `stage`, that is which of the two published steps answered: `layout` where the record
  itself was refused, which `assessCapture` then refuses with the same code because it parses first, and `reading`
  where the record is whole and the answer came from a held slot's recomputed bytes, the signature leg, the pinned
  roots, or the clock. `status` is one of the three a verdict has: `repeated`, `qualified`, `unassessed`. `stated` is
  the record's claim about the bytes it held and `repeated` is what this reader established over them, published
  apart because a verdict carrying one word would let the claim be read as the finding. The original bytes of every
  row but 5 are the document `data/receipts/receipt-valid-v1.cbor` publishes, and
  `packages/fixtures/test/capture-vectors.test.ts` requires each of the rest to be that file byte for byte while
  reading that count out of this sentence rather than keeping its own, so a capture in this suite is of evidence the
  repository already seals. The five that state other bytes say which: the deployment manifest, the receipt with one
  bit changed inside it, the re-framed envelope stated twice, once against the digest of the document the source
  produced and once as its own original, and the version 2 receipt `data/receipts/receipt-enc-plain-v2.cbor`, which
  the row stating `check.receiptFormatVersion` as 2 carries as read out of that file and held to it byte for byte.
  The one bound this suite measures rather than quotes is the address a collateral slot states: a row at 2,048 bytes
  of UTF-8 is taken and a row at 2,049 is refused. The key material this file publishes is public halves and kids;
  the private half beside them is the one `data/keys/receipt-key-v1.json` already publishes, which the last section
  of this document names.
- **Import envelope.** Hand the envelope the row publishes to `parseImportEnvelope` for the layout's answer and to
  `readImportEnvelope` for the reading's, and compare what comes back with the row: the `report` rows in order,
  `originalSha256` over the bytes the reader hands back, `normalizedSha256` over what the shipped rules produce from
  them, and the `derived` row with its `k`, `derivedBy` and `basis`. `key` is what `importEnvelopeKey` answers for the
  parsed envelope, and `import-v1.json` publishes 5 accepted rows and 10 refusals. The accepted rows that state no
  `exportEdit` hold the bytes `data/exports/provider-export-v1.json` publishes, byte for byte, and the generator
  stops unless that file is the export it wrote and unless the shipped rules read every position of it; a row that
  states an `exportEdit` names the edit it makes instead. The row `honest-export-imported-again` is the second intake
  of `honest-export-imported`: its `imported` block differs, its `key` is the first row's key, and its original is
  the same bytes, which is the record the twice-import claim is made of. The two report kinds are published on the
  pair `unsupported-field-export` and `missing-field-export`: one `unsupported-field` row for a position no rule
  reads and one `missing-field` row for a position a rule reads that the export states nothing at, and a port that
  merges them reports a field this reading chose not to read as one the provider withheld. A refused row states
  `stage`, which is `layout` where `parseImportEnvelope` refused the document, which `readImportEnvelope` then
  refuses with the same code because it parses first, and `reading` where the layout took the bytes and the refusal
  came from the normalization or from the re-derivation of a derived row.
- **Retention assessment.** Take the document out of the row and hand it to `parseRetentionAssessment` for the
  layout's answer and to `assessRetention` for the outcome, then compare the outcome, the coverage result, its
  basis, ranges and reasons, and the assessment's own reasons with the row. `retention-assessment-v1.json`
  publishes 25 assessment rows and 15 refusals. The assessed rows are whole documents the layout takes; each
  states the outcome the reading computed for it when the file was written, and a row whose evidence moved
  without its stated outcome moving is a file the generator refuses. The eight rows whose name begins
  `produced-` are the producer's output rather than documents typed by hand: the generator hands each one a
  scope declaration and a coverage observation to `produceRetentionAssessment` in `@ashaveri/sdk`, records the
  document that writer returned, and refuses the run unless the producer's canonical bytes re-parse to that
  document and `assessRetention` reads it back to the outcome the producer intended. The producer's rule is
  that it fills `scope` and `coverage` from evidence and places the deployment's claim in the `assessment`
  block, then runs the shipped reader over the bytes and emits only what that reader takes: a `met` claim over
  span-only evidence or over a missing independent pin is refused at the writer under
  `RETENTION_ASSESSMENT_DISAGREES`, so no row here is a document its own reader would reject. A refused row
  states `stage`, which is
  `layout` where `parseRetentionAssessment` refused the document, which `assessRetention` then refuses with the
  same code because it parses first, and `reading` where the layout took the document and the reading refused
  the stated outcome its own evidence did not support, under `RETENTION_ASSESSMENT_DISAGREES`. Two rows are the
  pair the suite exists for: `continuous-coverage-met` is a period the sequence evidence genuinely covers, and
  `span-only-would-have-met-under-the-span-rule` is the oldest and newest survivors one declared period apart
  with the newest head matching the pinned head, which the old span rule would have called met and this reading
  answers indeterminate. The maximum minus the minimum timestamp has no path to `met`. The checkpoint evidence
  is held to the same rule: `checkpoint-range-gap-indeterminate` leaves a stretch of the intake unwitnessed and
  answers indeterminate, and `checkpoint-head-mismatch-not-met` closes the intake on a head the observed head
  does not match and answers not met.

## Every suite refuses something

Each of the twenty suites the table above lists carries at least one case whose stated verdict is a refusal,
and every code those cases name is one [error-codes.md](error-codes.md) lists. The twenty are that table's
rows, which `packages/fixtures/test/vectors-doc.test.ts` counts and compares with this sentence rather than
trusting it. That is the half a second implementation cannot agree with by accident: an accepted case and
a refused one, drawn from the same
bytes, differ in exactly the rule under test, and a port wrong in the same direction as this one still
has to answer the refusal with the code the row names. A case that fails for some other reason than the
one stated is a wrong vector, and the row's note says which fact it turns on.

The refusals are near misses rather than garbage on purpose. A digest is off by one byte, a signature by
two characters, a nonce by a single byte width, a marked span by one field of one member, a store record
by one bit inside its own bytes or by its length prefix lying about its size, a protected header by the one
label it added or the one integer it spelled as a float, a redaction by the one record it did not name or by
the chain head it took from the pack rather than recomputed, an inventory by the one byte at the end of its run
label or by the one row a folded list left out, a capture record by the one bit inside its original, by the
other base64url spelling of the very same bytes, or by the one member of an eight-member statement left unspoken,
and an import envelope by one member no version defines, by a derived row that rests on another original, or by a
derived row that is not the bytes the transformation it names produces.
Each is one small edit to
bytes this repository already publishes, so reproducing it is reading a row and not guessing at what the
author meant. The client path over them is in `packages/cli/test/vector-conformance.test.ts`, which
drives the receipt fixtures, the marked region, the request and response digests, the proof of possession,
the store chain, the sealed deployment manifest, the pack, the redaction manifest and the epoch inventory through the shipped
verification code rather than
through a copy of the rule it is checking, and asserts the verdict in both directions: the accepted rows
accepted, the refusing ones refused for the reason stated. The suites that one file does not reach are named
where each is read. The export suite travels the client path
through `packages/cli/test/verify-handover.test.ts` instead, beside the command's own cases. The capture
rows are read by the two published capture entry points themselves, `parseCaptureRecord` and `assessCapture` of
`@ashaveri/sdk`, in `packages/fixtures/test/capture-vectors.test.ts`, because those two are the shipped reading of
this format and no command of this package reads a capture record, and the import rows are read the same way by
`parseImportEnvelope` and `readImportEnvelope` in `packages/fixtures/test/import-vectors.test.ts`, because an
import envelope is read by a library caller and no command of this package reads one. The assessment rows are
read by `parseRetentionAssessment` and `assessRetention` in
`packages/fixtures/test/retention-assessment-vectors.test.ts`, because a retention assessment is a library
surface and no command of this package reads one. The disclosure record, the hold record, the model inventory,
the incident preservation bundle and the challenge binding are read the same way, by the doors the format
package ships for each of them, in `disclosure-record-vectors.test.ts`, `hold-vectors.test.ts`,
`model-inventory-vectors.test.ts`, `incident-bundle-vectors.test.ts` and `challenge-vectors.test.ts`: the
first four are unsigned records no command dispatches on a content type, and the fifth states a pre-image
rather than a document a reader is handed. The epoch inventory rows are read there by the two
exported inventory readers, `verifyEpochInventory` and
`decodeEpochInventory`, rather than through a command, because the claim a port has to satisfy at those two
doors is about the library surface, and that block names the file which answers the same rows at the command
edge. Two verbs reach an epoch inventory at this command line: `ashaveri verify-handover`, which takes the type
out of the document's own protected header, and `ashaveri verify-epoch-inventory`, which is that same dispatch
with the type pinned to one value. Those rows are therefore witnessed three times over the same published
bytes: by `packages/fixtures/test/epoch-inventory-vectors.test.ts`, which reads the format package's own
reader, by the consumer's path named above, and by `packages/cli/test/epoch-inventory-at-the-command-edge.test.ts`,
which replays every row through `ashaveri verify-handover` and holds the pinned verb's report against that one
on the rows it names.

## Regenerating

```sh
pnpm --filter @ashaveri/fixtures generate
pnpm --filter @ashaveri/fixtures generate:challenge
pnpm --filter @ashaveri/fixtures generate:pop
pnpm --filter @ashaveri/fixtures generate:req
pnpm --filter @ashaveri/fixtures generate:res
pnpm --filter @ashaveri/fixtures generate:marking
pnpm --filter @ashaveri/fixtures generate:disclosure-record
pnpm --filter @ashaveri/fixtures generate:hold
pnpm --filter @ashaveri/fixtures generate:incident-bundle
pnpm --filter @ashaveri/fixtures generate:model-inventory
pnpm --filter @ashaveri/fixtures generate:chain
pnpm --filter @ashaveri/fixtures generate:export
pnpm --filter @ashaveri/fixtures generate:manifest
pnpm --filter @ashaveri/fixtures generate:pack
pnpm --filter @ashaveri/fixtures generate:redaction
pnpm --filter @ashaveri/fixtures generate:destruction-receipt
pnpm --filter @ashaveri/fixtures generate:epoch-inventory
pnpm --filter @ashaveri/fixtures generate:capture
pnpm --filter @ashaveri/fixtures generate:import
pnpm --filter @ashaveri/fixtures generate:retention-assessment
pnpm --filter @ashaveri/fixtures generate:scan-allowlist
```

The generators live beside the loaders in `packages/fixtures`, and running all of them after a change
to anything they publish has to leave the working tree clean; that is a check in CI, so a published
file cannot quietly fall behind the code it records. The chain generator is the one with a volume in
it: it writes real stores in a temporary directory and publishes what came back off disk. The scan
allowlist takes its candidates from the roster in `scan-allowlist.json` rather than from every vector
file the steps above write: some entries are values this script recomputes from published bytes and
refuses when no bytes it can name digest to them, and the rest are exemptions the roster states itself
and refuses when the bytes at their path no longer carry them. It runs last because the roster names
files the generators above publish, and it publishes a scan config rather than a vector file.

## What a mismatch means

A single failing vector is a difference in your implementation, not a family of them, and the shape
of the difference usually says where:

- **A digest of a body or a response differs.** You hashed something other than the bytes on the
  wire: a re-serialization after parsing, a decoded text form, a body with a trailing byte you
  trimmed, or a stream hashed a write at a time instead of as a whole.
- **`req` differs between this suite and `pop-v1.json` for one body.** You have two code paths to the
  same hash and they are not fed the same bytes.
- **A chain image differs by its first bytes, or by an alignment you can see.** `len` covers `kind`
  through `digest` and nothing else, every integer is unsigned big-endian, and the digest is taken
  over everything between the length prefix and itself. Most layout disagreements are one of those
  three.
- **A marked region is located but does not hash, or is not located at all.** The region is a span of
  the response's bytes and nothing else: a stream's line is published without its terminator, a
  buffered member is published with its quotes and its colon, and a body whose content is multi-byte
  sits ahead of it counting in bytes. A port that re-serializes a member from a parsed object has
  hashed different bytes and will fail the buffered cases while passing everything else.
- **A refusal is accepted.** Your reader checks a record's digest and not the chain, or checks the
  chain and not the record's own bytes, or treats a retirement as position-independent. This is the
  class of mismatch that matters most: a reader that accepts these images cannot tell an operator
  that a receipt was removed.
- **Everything matches except one encoding.** Unpadded base64url, lowercase hex, and no separator
  characters in either. A port that emits padded base64url or uppercase hex has not failed the
  format, only the reading of it.

If you believe a published vector is wrong, that is an argument to bring to this repository, and not
something to work around in a port. Until it is settled, the file is the contract and your
implementation is the deviation.

## The limit of what this proves

These vectors check bytes. They say nothing about trust:

- Nothing here establishes that a key belongs to anybody. The signing keys published in
  `data/keys/receipt-key-v1.json`, in `pop-v1.json`, in `export-v1.json`, in `manifest-v1.json`, in
  `pack-v1.json`, in `redaction-v1.json`, in `epoch-inventory-v1.json`, as the public half beside the export
  ride of `model-inventory-v1.json` and `incident-bundle-v1.json`, and in the `layout.keyMaterial` of
  `capture-v1.json` are test-only, labelled as such in the files themselves, and protect nothing. A port that
  verifies against them has exercised its verifier, not appraised a deployment.
- Nothing here touches attestation. Evidence documents, platform roots, device certificate chains and
  the measurements they name are checked against vendor anchors no file in this directory holds, and
  a byte-exact reimplementation of every suite in `data/` is compatible with a deployment that should
  not be trusted at all.
- A passing port is not a certified port. It is a reimplementation that agrees with this one on the
  cases chosen here, which for the payload versions these fixtures carry are the field set, the digests and the framing,
  the marking member, the disclosure of the source
  an instant came from, the anchor of the context an appraisal ran on, the list of items a response
  was made of, and the count of those anchor slots a client's policy demands be stated as taken in,
  which the receipt suite publishes as the verdict its reader gives under each posture rather than as a
  rule about bytes. Those cases are examples of where
  implementations have been known to differ rather than an exhaustive sweep of the format's state
  space. Conformance to bytes and soundness of judgement are different claims, and only the first is
  testable this way.
- The store chain vectors pin a file format and the retention behaviour those vectors exercise: a
  count cap, an age bound, a compaction, a repair. They do not commit anyone to a retention period,
  and what a deployment promises to keep is stated where retention is stated, not here.
- The disclosure record vectors pin a layout, a measured fixture path, and one recorded run of the same
  completion through applications this repository does not own. The roster's outcomes are what the
  published extraction rule locates after each transformation the harness implements; the block named
  `rule.realContentPath` states what it locates in the bytes a browser rendering, a browser PDF export, two
  text extractors and one optical engine produced, every verdict readable off the published stage bytes
  and every stage naming the application and version that wrote them. Neither half reaches past those
  bytes: the run is one machine's applications at the versions it recorded, not every renderer a customer
  might meet, and no row states that a duty applies or was met. The duty pointers are pointers for
  counsel rather than conclusions.
- The hold record vectors pin a layout and the three consultation doors. The record carries no signature,
  so nothing here authenticates one: a reader weighs the layout and the reach, and the trust in a hold
  arrives from whoever hands it over beside the receipts it speaks of, the export container being what
  carries these bytes as evidence under its own signature. The consultation rows say which shipped door
  suspends which call at the fixture instants the `rule` block states, and they say nothing about whether
  a matter calls for a hold, nothing about a deployment's own periods, which a hold changes none of, and
  nothing about a notification deadline, which stays the deployment's process obligation. The refusal of a
  redaction and the refusal at a command edge are read in their own suites and not here.
- The model inventory vectors pin a layout and the split between bound and asserted fields. The bound
  cases are replayed beside the manifest bytes each record designates, and the mutation pair witnesses
  the split: a bound mutation is refused and an asserted mutation is read. The pointers are pointers
  for counsel rather than conclusions, the extract is labeled fixture and describes no live deployment.
  The APP extract's scope states the enacted periods transcribed from the corpus cut the appSource
  block names, whose digests were measured over the corpus files; the in-force APP 1.1-1.6 context
  stands under its own source label in that cut, and no consolidated text combining the two versions
  is assembled here.
- The incident preservation bundle vectors pin a layout, the arithmetic of one floor and the split between
  the fields copied from a designated hold and the fields the deployment asserts. The record carries no
  signature, so nothing here authenticates one: the trust in a bundle arrives from whoever hands it over
  beside the receipts and the hold it speaks of, and the export ride states that the two records travel as
  inline originals of a signed container rather than that the container vouches for what they say. The
  pointers are pointers for counsel rather than conclusions, and no row here states that a provision
  applies or was met: the accepted records state a thirty-day and a ninety-day floor and the reader answers
  for both on the arithmetic alone, because the days are the deployment's own statement. What the vectors
  say nothing about is whether the material the hold covers is complete at its source, and whether any
  deadline a deployment owes anybody was met, which stays that deployment's own process obligation.
- Which published families are one pair is a fact of the bytes and not of a reader's guess. The receipt
  fixtures under `data/receipts/` and the row `paired-with-the-published-receipt-family` of
  `manifest-v1.json` describe one deployment, so a published receipt and a published manifest can be
  brought to `ashaveri verify-receipt` as a pair and the weights comparison holds. Two rows of
  `manifest-v1.json` state that deployment in their payload: `paired-with-the-published-receipt-family`,
  and `protected-content-type-of-a-receipt`, whose document is the published receipt
  `data/receipts/receipt-valid-v1.cbor` handed to the manifest reader rather than a manifest illustrating
  a format of its own. Every other row of `manifest-v1.json` states `ashaveri-mock` at `mock-instance-1`
  in its payload, except `payload-byte-changed-after-sealing`, whose payload carries that instance with
  one byte of its text flipped, and `envelope-truncated-mid-document`, whose bytes stop before any
  payload is reached. The mock payloads name one model, `mock-model-1`, which no receipt of that corpus
  states, which is why a published receipt brought beside the manifest of `sealed-under-designated-key`
  is answered `MODEL_UNDECLARED`. That refusal is two documents describing two deployments, and a reader
  who takes it for a failed check has been misled by nothing but the assumption that one file's rows are
  one deployment's rows.
