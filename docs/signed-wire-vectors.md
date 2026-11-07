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
bytes invalidates an existing signature, while signing the retained nested bytes
is supported. These are distinct existing behaviors, not a claim of uniformly
rejecting unknown fields throughout every signed message.

`TestCanonicalSignatureVectors` checks policy versions 1 and 2 and media proof v2,
including production signing and verification, domain separation, ordering and
unknown fields at each populated nested message kind.
`TestCanonicalReceiptSignatureVector` checks receipt v1 signing and verification,
loss ordering, rejected unknowns and authenticated nested unknowns. Existing
`mediarules/wire/legacy_vectors_test.go` additionally preserves legacy media update
v1/v2 and historical packet field 16 proof vectors.

These checks detect changes to the decoded-message signing contract. They do not
establish raw-wire duplicate-field rejection, pre-decode field/depth bounds,
cross-language canonical protobuf guarantees, or rolling-upgrade negotiation.
Those require separate validation at receiving boundaries.
