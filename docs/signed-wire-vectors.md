# Signed wire compatibility vectors

The fixtures in `internal/pkg/filterpolicy/testdata/signature_vectors.json` and
`internal/pkg/packetreceipt/testdata/signature_vectors.json` describe the current
signed inputs. Each contains the unsigned protobuf bytes, complete signing input
and Ed25519 signature as hexadecimal. They use the public test seed `00 01 ...
1f`, which must never be used outside tests. The protobuf bytes were assembled
independently from field numbers and varint/length-delimited encoding; signatures
were produced independently with Python's cryptography Ed25519 implementation.
Production encoders do not generate expected fixture values during tests.

| Artifact | Version | Input before signature algorithm |
| --- | --- | --- |
| Shared policy | `PolicySnapshot.protocol_version` 1 or 2 | UTF-8 `lippycat/shared-filter-policy/v1`, one NUL byte, deterministic protobuf of `PolicySnapshot` |
| Capture media proof | Media proof v2 | UTF-8 `lippycat/capture-selection-media-rule/v2`, one NUL byte, deterministic protobuf of `MediaRule` with `capture_signature` cleared |
| Raw custody receipt | `RawPacketReceipt.protocol_version` 1 | UTF-8 `lippycat/raw-packet-receipt/v1`, one NUL byte, deterministic protobuf of `RawPacketReceipt` with `signature` cleared |

Policy protocol 2 retains the established policy **v1** prefix; its version field
is part of the signed bytes. The media proof has no embedded proof-version field;
its v2 prefix is distinct from the surrounding media update's protocol field.
Changing either convention requires a coordinated compatibility change. The
fixtures establish existing behavior without changing wire or storage formats.

Ed25519 signs the complete input directly. ECDSA signs its SHA-256 digest using
ASN.1 encoding; RSA uses SHA-256 with PKCS#1 v1.5. The fixed signature fixtures
exercise Ed25519. They do not prescribe deterministic ECDSA signature bytes.

Policy producers sort filters by ID. For policies with selection grants, producers
sort source IDs; they sort grant IDs and scopes by hunter ID then numeric domain.
Verifiers require the corresponding strict ordering and reject duplicates.
Other repeated fields retain their supplied order. Media proofs and raw receipts
retain supplied repeated-field order, including filter IDs and loss ranges;
reordering them changes the authenticated input. Deterministic protobuf marshaling
does not independently sort repeated fields or promise a universal encoding for
arbitrary incoming protobuf byte streams.

Policy verifiers reject unknown fields in the wrapper, snapshot, filters, grants
and scopes. Media proof validation rejects unknown fields in the rule, session,
call, selection references, scopes and endpoints. Raw receipts reject unknown
fields in the receipt and identity. Current receipt v1 retains and authenticates
unknown fields within nested loss ranges: inserting, removing or changing those
retained value bytes invalidates an existing signature, while signing the retained
nested content is supported. Stock protobuf decoding canonicalizes unknown tag
varints; unknown value encodings and groups retain the existing decoder behavior.
The signature authenticates the decoded message’s deterministic serialization,
not every original received tag byte. Unknown-field handling remains specific
to each artifact and nested message kind.

`TestCanonicalSignatureVectors` checks policy versions 1 and 2 and media proof v2,
including production signing and verification, domain separation, ordering and
unknown fields at each populated nested message kind.
`TestCanonicalReceiptSignatureVector` checks receipt v1 signing and verification,
loss ordering, rejected unknowns and authenticated nested unknowns. Existing
`mediarules/wire/legacy_vectors_test.go` additionally preserves legacy media update
v1/v2 and historical packet field 16 proof vectors.

The vectors detect changes to the decoded-message signing contract. The
`internal/pkg/signedwire` receiving boundary additionally checks original bytes
before typed decoding: duplicate singular fields and oneofs, duplicate map keys,
nonminimal known encodings, scalar narrowing, malformed lengths and bounded
traversal are rejected. Unknown nested receipt loss-range bytes retain the v1
behavior above; the validator does not rewrite authenticated evidence.

Policy publication, snapshot and signed-envelope inputs have a 4 MiB limit,
10,000 filters, depth 32 and 100,000 traversed fields. The complete signed wrapper
must fit the byte and traversal limits, including its signature. Producers and
direct verifier callers enforce the same bounds. Media rules keep their 1 MiB
limit; receipt bounds retain the existing transport and collection ceilings.
Individual protected roots have bounded traversal. The media/learned subscription
owner also supplies its resolved per-message byte and rule limits to the decoder.
It checks the complete raw update size and counts additions and removals
separately before typed allocation. No default rule count replaces a configured
limit. Cumulative snapshot bytes and staged rule counts stay with the stateful
receiver, which checks them before appending or publishing a chunk.
Known opaque policy/proof bytes are checked at their authority consumers and in
protected transport paths. The codec retains the stock `proto` content subtype
and ordinary peers remain compatible.

These checks narrow accepted ambiguous/oversized inputs without changing a
signing prefix, protobuf schema or queued artifact format. Older peers can still
produce accepted unambiguous inputs. Invalid or oversized retained policy state
fails closed; it is never silently truncated or re-signed. Publish a smaller
policy through the authenticated authority before upgrading a node that retains
an oversized policy. No cross-language canonical protobuf guarantee, new revision
negotiation, key rotation or automatic retained-data migration is established.

The signing-profile suite in
`internal/pkg/filterpolicy/signature_profiles_test.go` checks the same independently
assembled inputs with Ed25519, ECDSA P-256/P-384/P-521 and RSA 2048/3072. ECDSA
continues using SHA-256 for every supported curve, as does RSA PKCS#1 v1.5.
Independent `x509.CheckSignature` checks and separately loaded product verifiers
reject wrong keys, changed inputs and incorrect domain prefixes. Weak RSA and
mismatched private keys are rejected. These are current-implementation profile
checks; they do not establish historical-binary or cross-language interoperability.
