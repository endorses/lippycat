# Fresh authentication for reliable raw destinations

Status: raw hunter runtime authentication, explicit command controls, single-use startup intent, native activation gates, blocked-custody retention and offline administrative purge are implemented. Direct and relayed fresh-proof startup are qualified. Production signed-denial issuance and broader lifecycle qualification remain open. Existing packet opens, custody receipts and their signing inputs are unchanged. See the [purge command guide](../../cmd/rm/README.md#offline-spool-purge) and [raw store ownership contract](raw-destination-access.md).

## Existing trust and the replay boundary

Reliable raw custody names a source, producer session, capture epoch, logical destination and ACK scope. `packetreceipt.Verifier` verifies the configured end authority's key and authority identifier against that complete identity. That authority can sit behind relays; the TLS peer on the hunter connection can be a different machine and key.

The first `ReliablePacketControl` can carry a signed `RawPacketReceipt` with zero sequence, loss generation, digest and retirement fields. The receiver signs this readiness in `internal/pkg/processor/reliable_packets.go`. Its signing input has no request nonce, connection identity, timestamp or expiry. The same bytes remain valid after reconnecting the same retained producer identity. The hunter also accepts legacy readiness without a receipt. Both behaviors preserve existing transport compatibility; neither establishes fresh destination authorization.

`TestLegacySignedReadinessReplayDoesNotClearDestinationBlock` in `internal/pkg/hunter/packetforwarding/readiness_replay_test.go` demonstrates this boundary through the actual readiness parser, a block, a store reopen and replay of the original signature. It verifies that compatibility readiness leaves the block and custody intact. It does not claim that a hostile relay was authenticated by the test fixture.

A CA-valid relay's registration response, gRPC status, flow control or forwarded old signature cannot prove the current decision of the final receipt authority. Invalid signatures, malformed controls, EOF, TLS failures, timeouts and unavailable routes must not create or clear a durable access decision.

## Additive authority RPC

A separate unary method belongs to `ReliablePacketService` in `api/proto/data.proto`:

```protobuf
rpc AuthenticateDestination(RawDestinationAuthRequest)
    returns (RawDestinationAuthStatement);
```

New messages avoid adding fields to existing packet opens or custody receipts. Existing raw parsers reject unknown fields. The additive method keeps their strict packet contract and all existing receipt signing bytes intact. An older server returns `Unimplemented`; this means fresh authentication is unsupported, never permission to downgrade an explicit re-enable request. Ordinary legacy delivery and signed custody processing remain available under their existing authorization rules.

The request contains:

| Field                | Contract                                                                                                                                                            |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `supported_versions` | Exactly `[1]` initially; bounded to at most four distinct supported nonzero values in future implementations.                                                       |
| `identity`           | Exact current `RawPacketIdentity`, including destination and ACK scope.                                                                                             |
| `challenge`          | Exactly 32 bytes from `crypto/rand`, freshly generated for this RPC attempt.                                                                                        |
| `relay_id`           | Empty on a direct hunter request; a relay substitutes its own authenticated processor identity when forwarding. This routing field is outside the signed statement. |

The statement contains `version`, the complete `identity`, the exact `challenge`, `decision`, `authority_id` and `signature`. Version 1 decisions are `GRANTED`, `PERMISSION_DENIED` and `AUTHENTICATION_REJECTED`; zero and all other values are invalid. There is no arbitrary reason text, packet payload, sequence acknowledgement, loss coverage or retirement meaning. The selected version is signed and must have been offered. The response is a statement about this authenticated origin's access to this logical destination and scope, rather than authorization for a specific relay to mutate custody.

The authority signs the deterministic encoding with `signature` cleared under the new domain:

```text
lippycat/raw-destination-authentication/v1\x00
```

Reuse the receipt authority's configured key and supported key algorithms, with the same SHA-256 treatment for RSA/ECDSA and direct domain bytes for Ed25519. The verifier must require its configured authority identifier and key; incoming fields never select trust. Existing `lippycat/raw-packet-receipt/v1` signing input and published signature vectors remain unchanged. A new parser rejects unknown fields, unsupported versions/decisions, noncanonical bounded values and any identity or nonce mismatch before exposing an authentication result.

A signed denial requires an independently authenticated binding to the origin identity or its already established delegation. If that binding cannot be established, return an ordinary untrusted RPC error without signing a persistent denial. A relay must not obtain a durable denial for an arbitrary victim by substituting an invalid origin/delegation claim. A recognized authenticated origin whose destination permission has been withdrawn can receive a signed denial even though packet admission is refused. `AUTHENTICATION_REJECTED` is usable only when the authority can still establish which configured origin the rejected credential belongs to; otherwise it is an unsigned failure.

## Freshness, generations and state publication

Keep at most one outstanding challenge per packet-pass authentication attempt. Generate another challenge for every retry, even when producer session and capture epoch remain unchanged. Never derive it from those identities or a sequence counter. Randomness failure aborts the attempt. An authority can answer statelessly; no growing nonce table, durable nonce history, clock synchronization or new custody journal is required.

The hunter captures the current connection/source generation, packet-pass owner, stream owner, full spool identity and immutable local access state before issuing the RPC. Use the existing bounded setup context; discard responses after its cancellation, owner replacement or stream replacement. Verification requires an exact match to the outstanding challenge and captured identity. A replay from any previous attempt fails even if it carries a valid signature for the same retained backlog.

Local explicit `enabled` intent captures one startup blocked state. A verified `GRANTED` statement can clear only that target through `packetspool.EnableDestinationAfterAuthentication(currentIdentity, expectedState)`, after registration and raw readiness for the same current route have succeeded. Perform the owner-generation check and store CAS under the connection owner's serialization; an atomic check followed by an unfenced callback is insufficient. A concurrent reblock, capture-epoch rotation or replacement pass invalidates the attempt. Omission, endpoint edits, flow control, a valid custody receipt and a later reconnect do not create a new enable target.

A fresh signed denial closes new production and payload admission through `BlockDestination`, preserving all existing custody. Close or cancel blocked sends before waiting for a lock held across handoff. A failed publication retains the local block latch; uncertain durability requires recovery. An automatic denial check that returns `GRANTED` never clears a saved block without the explicit startup enable target. ACKs already earned for admitted payload remain valid and can settle custody while blocked; exact loss and expiry paths continue under the existing resource limits.

Do not persist the nonce or statement as a custody receipt. The existing access-state checkpoint extension persists the resulting enabled/blocked state and generation. Authentication changes no packet digest, sequence, loss version, retirement record or cleanup ordering.

## Relays and compatibility

A relay authenticates the immediate caller using the same current hunter registration or processor delegation used by reliable packet ingress. For central ACK scope, it forwards the identity, offered versions and challenge unchanged, substitutes only `relay_id`, and checks its registration/delegation generation before forwarding and before returning the result. The final authority performs its current destination/origin permission check and signs the statement. Relays cannot originate a grant, replace a missing signed response with readiness or treat an upstream status as a signed denial.

The new RPC is independent of payload ordering, PAUSE and retirement. It grants no relay custody and acknowledges nothing. It must not open or repair a producer store merely to answer the challenge. If destination authorization needs an existing origin record, read it under its current ownership contract; do not create packet state as an authentication side effect.

Apply explicit request/response limits before cryptographic work: request at most 4 KiB, identity components at existing 256-byte bounds, relay identifier at 256 bytes, exactly 32 challenge bytes, signature at most the existing 65,536-byte bound, and response at most 128 KiB. Cap client send/receive sizes to these request/response bounds and validate server-side encoded size and repeated-version bounds immediately after decoding, before cryptographic work or store lookup. The shared packet server retains its existing finite transport receive budget; ordinary Go unary interceptors run after decoding and do not create a smaller per-method allocation limit. A stricter pre-decode control budget would require a separate bounded endpoint or decoder and is outside this minimal change. One request and one response per attempt keeps memory bounded; failed routes do not accumulate response or challenge histories. Use existing attempt deadlines and reconnect policy rather than adding an unsourced latency or retry acceptance gate.

A direct endpoint can additionally prove that its verified TLS leaf public key equals the configured receipt authority key. Under that narrow condition, an actual PermissionDenied/Unauthenticated status from that RPC is attributable to the configured authority; a generic CA-valid relay does not satisfy it. This optimization must compare actual keys or SPKI and verified TLS chains, not certificate names, addresses, ACK scope labels or a claimed authority ID. The challenge RPC remains the uniform proof for relayed grants and denials. Do not expose a relayed enable control while relying on the direct-only optimization.

## Integration points and ownership

The wire messages, bounded `packetreceipt` signer/verifier and
`packetforwarding.RequestDestinationAuthentication` are implemented. The client
creates a fresh challenge for every call, privately snapshots request and response,
checks cancellation and verifies the configured authority before returning an
immutable typed decision. Bare RPC statuses and zero-valued decisions carry no
proof. Returning a verified decision does not mutate a spool or authorize a later
generation to reuse it.

The processor authenticates a direct source through its verified TLS identity and
current packet-mode registration, or a relay through its verified TLS identity,
current packet-mode registration and configured origin delegation. Final local
signing pins the exact registration. Relays release registration locks during the
bounded upstream call, preserve identity/challenge/version and return the opaque
statement only after checking their local registration and selected upstream
generation again. Authentication never opens a producer store or accepts custody.

The current receiver issues `GRANTED` only. Existing authorization has no separate
identity-preserving revoked-credential registry or mutable destination permission
source from which to issue a signed denial. Missing registration, invalid
delegation, unavailable destination, internal policy faults and interceptor
authentication failures stay unsigned errors. Both denial decisions are signed
and verified by the cryptographic contract for a future issuer that can establish
the authenticated origin independently; the receiver must not invent that proof.

The optional connection access hook captures an attempt before the readiness
probe and authenticates it after readiness validation. Initial setup, finite-pass
replacement and sealed retry share this boundary. Authentication runs outside
ownership locks; publication pins the exact connection generation, connection
context, packet pass and installed transport token. A denial cancels that payload
pass before its publication callback. Setup context and transport are captured
before asynchronous setup, so delayed readiness cannot adopt retired controller
fields. A configured hook requires a bounded setup and an authenticator; nil
preserves existing clients. These hooks do not themselves verify signatures or
mutate a spool: the hunter owner supplies those operations and enforces its full
identity and startup-state CAS.

Packet-spool block, enable and read-only owner checks compare the complete
identity before reporting mutable storage faults. A retired capture epoch cannot
block its successor or fault it through a stale callback. `MaintainRetention`
uses existing bounded expiry and exact-loss publication before deleting retired
records. Hunter starts an independent blocked-retention worker and joins it
before closing the spool. Disconnected custody therefore expires without an
accepted stream, new packet or fresh authentication result. Cleanup-only failures
remain retryable; uncertain publication and loss-capacity exhaustion stop the run
without inventing custody acknowledgements.

Hunter now installs a lifetime access owner when recovering the raw spool, before
native construction. `Config.PacketDestinationAccess` preserves explicit setting
presence. Explicit block publishes first; explicit enable captures only the
current blocked state and complete startup identity. The runtime supplies the
connection hooks and performs a fresh challenge for each initial, replacement or
sealed-retry transport. Only verified proof reaches durable callbacks. A later
block or epoch cannot renew the startup enable target. Unsupported old peers may
retain ordinary delivery compatibility, but cannot satisfy an explicit enable
attempt. Bare statuses never publish a denial or clear access state.

For signed denial, the spool compares complete identity and closes local
production admission in the same critical section before block publication.
The connection cancels that payload pass first. Input cancellation is atomic and
does not acquire capture lifecycle locks under the spool lock. Retained custody
and valid receipt processing keep their existing rules. A failed access
publication stops the run; a stale identity does not fault or cancel a successor.

Blocked `ConfigureCaptureProtocolPass` now registers only its factory, and
`Hunter.New` defers its separately typed HTTP factory. This prevents constructors
from starting native workers before access permits production. After verified
enable, bounded local setup constructs the native owner, installs its matcher,
validates finite EOF and confirms its concrete capability catalog before
creating the producer. Dormant registration uses the configured catalog with
generic RADIUS additions removed when a native selector is declared. A narrower
concrete path fails startup; it cannot renew registration to hide the mismatch.
Setup cancellation is rechecked before producer installation and readiness.
Successfully deferred native and HTTP owners use the run lifetime, independently
of the setup deadline.

Every receiving source activation, including restart and endpoint refresh,
checks destination admission. Production checks precede native observation
advancement and packet processing; the sink refuses unassigned blocked work
without consuming a raw sequence or manufacturing transport loss. Reconnect
reuses an installed native owner, and joined repeated-pass rearm retains its
existing authority. Tap uses a separate capture-pass owner.

The persistent `--destination-access` flag, exact
`LIPPYCAT_HUNTER_DESTINATION_ACCESS` environment variable and selected-file
`hunter.destination_access` setting resolve in that order before the implicit
`enabled` default. Selected-file mode and presence are snapshotted together;
unchanged flag defaults and later Viper overrides cannot manufacture explicit
enable intent. Values must be exactly `enabled` or `blocked`. Explicit use
requires reliable packet mode, a persistent spool, a receiver and verified mTLS.
Operator guidance and the English, German and Catalan manual describe recovery
and the independent raw/event store namespaces and downgrade boundaries.

An actual mTLS hunter–relay–authority test verifies fresh explicit enable,
matcher/native activation and central custody settlement. The relay has a
distinct CA-valid key; re-signing a grant with it cannot substitute for the
configured end authority. Valid old-nonce replay, unsigned status errors, an old
peer, malformed proof and replaced origin registration leave the exact saved
block and retained bytes intact. Negative tests wait for the next fresh client
attempt before cancellation and check that the authority accepted no custody.
Omitted intent remains blocked after an accepted real authority grant.

Additional failover/retirement lifecycle qualification and an authenticated
denial issuer remain open. The existing receiver still issues grants only; a
synthetic signed-denial test peer does not establish a production revocation
policy.

Offline `lc rm packet-spool` uses
[`OpenForAdministration`](../../internal/pkg/packetspool/administration.go) and
[`PurgeForIdentity`](../../internal/pkg/packetspool/purge.go) after the runtime
owner has stopped and joined. Exact identity/access/frontier comparison precedes
a single commit of fresh `operator_block` and exact loss coverage, then deletion.
Even an empty purge invalidates an older startup enable target. Failed or
uncertain publication cannot delete retained payload; committed cleanup failures
preserve durable loss coverage for retry. Restart with omitted access intent can
authenticate and settle signed loss receipts without starting native processing
or capture or clearing the saved block. Purge is neither authentication nor
receiver custody acknowledgement. Processor/tap event-root purge has separate
[partial retry semantics](upstream-destination-access.md#offline-administrative-purge).

| Area                   | Files and ownership                                                                                                                                                                                                                           |
| ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Wire contract          | `api/proto/data.proto`, `api/gen/data/`: additive RPC and new messages only; regenerated descriptors; old-method and old-peer compatibility tests.                                                                                            |
| Cryptographic contract | `internal/pkg/packetreceipt/`: new domain-separated signer/verifier helpers, strict statement validation, deterministic vectors, nonce/identity substitution tests; preserve existing receipt vectors.                                        |
| Final authority        | `internal/pkg/processor/reliable_packets.go`: new authenticated RPC handler, permission decision without custody mutation, current source/delegation checks, signed response.                                                                 |
| Relay                  | `internal/pkg/processor/reliable_packets.go`, `internal/pkg/processor/upstream/`: bounded forwarding through the selected live upstream generation; opaque signed statement returned unchanged; no fabricated grant or signed denial.         |
| Hunter stream          | `internal/pkg/hunter/packetforwarding/`: one fresh challenge per attempt, typed verified-result boundary, no authentication authority derived from existing readiness; preserve its sole Recv owner.                                          |
| Connection lifecycle   | `internal/pkg/hunter/connection/manager.go`, `packet_pass.go`, `packet_retry.go`: callback after fully validated registration/readiness, serialized generation/pass checks before CAS, trusted rejection before ordinary disconnect/failover. |
| Local owner/config     | `internal/pkg/hunter/reliable_packets.go`, `packetspool/`, command configuration: startup intent target and exact identity/CAS, independent blocked retention, source quiescence, no default-based enable. Existing storage owns persistence. |

Wire/crypto, receiver/relay, hunter stream/lifecycle and integration tests retain these ownership boundaries. Existing packet and receipt contracts remain independent of administrative purge and local access intent.

Send failures require care: a gRPC `Send` can report EOF while the sole concurrent control receiver owns the final status. Never start a second Recv from the sender to recover it. Preserve terminal proof through the existing receiver owner and coordinate cancellation; a generic EOF remains a transient route failure. Neither a local store/callback error nor an independent RPC may borrow authentication from another successful stream.

## Required correctness evidence

- [x] Verify legacy readiness replay remains compatible but cannot clear a saved block.
- [x] An old authority statement fails against a new nonce for the same full identity; different identity, destination, scope, version and decision substitutions fail.
- [x] An actual direct mTLS hunter/processor path preserves blocked native and capture startup, activates explicit enable once after fresh proof, and leaves omitted or explicit-blocked intent dormant while retention continues.
- [x] A real hunter–relay–authority path grants explicit enable only after fresh end-authority proof; a relay with a valid unrelated TLS certificate cannot forge or replay it.
- [ ] Unsigned errors, malformed statements, invalid origin/delegation claims, old peers and stale generation callbacks leave a persisted block intact.
- [ ] Fresh signed denials block all new reliable production and handoff across restart/failover while admitted signed ACKs, exact expiry/loss and retention bounds remain correct.
- [ ] Direct pinned-authority status classification, if implemented, fails closed for different TLS keys and never lends proof to local callbacks or unrelated RPC failures.
- [ ] Failed/uncertain access publication preserves exact custody and old/new-state recovery, and canceled authentication/retention workers join during shutdown.
