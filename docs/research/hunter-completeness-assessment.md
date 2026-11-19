# Hunter completeness assessment

Date: 2026-10-30

Reviewed branch: `main`

Reviewed revision: `e774552d59df33c6c09bf02fdb505c020214637e`

This assessment records that baseline. Subsequent fixes and their verification are
tracked in the [implementation plan](../plans/hunter-completeness-implementation.md)
and the [finding coverage ledger](hunter-completeness-coverage.md).

## Assessment

The hunter has substantial capture, filtering, protocol-analysis, failover, and
durability infrastructure. Feature completion primarily requires tightening the
behavior across those components. The largest gaps are continuous selection
authority, capture activation errors, producer-wide resource limits, transport
control validation, destination isolation, bounded shutdown, and stream-aware
protocol selection. API-key authentication and user-facing offline hunter capture
also need implementation.

This is a source and test review, not an executed interoperability, crash-recovery,
or performance qualification. Tests cited below show existing coverage and, in
some cases, explicitly document behavior that needs to change. No tests or
benchmarks were run for this report. Findings describe the reviewed revision;
older research documents are not treated as evidence of current feature support.

Core correctness work applies to every hunter. Optional capabilities such as
reliable packets, protocol events, offline replay, and individual analyzers add
their own completion work when enabled. Their absence does not make every basic
live-capture deployment unusable. Conversely, having a parser or shared reader in
the repository does not establish that a hunter command uses it correctly.

## Coverage overview

| Area                  | Existing foundation                                                                               | Remaining work                                                                                                      |
| --------------------- | ------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| Configuration         | Shared command construction, Viper settings, protocol catalog, some strict resource parsers       | Deterministic file selection, environment bindings, leaf-level aliases, complete early validation, missing settings |
| Live capture          | Multiple interfaces, BPF, captured/original lengths, timestamps, typed provenance                 | All-source activation barrier, configurable snaplen, cooked-v2 support, complete observation scope                  |
| Selection             | IP/CIDR, SIP/phone, DNS, TLS, email and RADIUS matching; semantic selection proofs                | Applicable enabled-rule projection, all-match attribution, uninterrupted predicate lifetimes, final handoff checks  |
| Queueing              | Separate regular/SIP capacities, priority service, fallback counters, TCP predecessor ordering    | Shared payload-byte ceiling, configurable and scoped SIP promotion policy, shutdown loss accounting                 |
| Reconstruction        | Bounded IPv4 state, SIP TCP quotas, detector limits and diagnostics                               | IPv6 aggregate bounds, overlap handling, shared scope/clock rules, producer-wide accounting                         |
| Protocols             | SIP/media, DNS, TLS/ECH, HTTP, mail, RADIUS, SMS, SSH and DNS-notice components                   | Consistent hunter integration, framing and transaction correctness, fingerprints, nested encapsulation provenance   |
| Best-effort transport | Single stream sender, send timeout, queue/disk overflow, flow control                             | Persistent pacing, strict controls, post-queue selection revalidation, capture-lifetime analysis across reconnects  |
| Reliable packets      | Private spool, signed content-bound receipts, destination identity, replay and exact loss records | Presence-aware controls, complete validation before retirement, persistent destination blocking                     |
| Protocol events       | Negotiated profile/kinds, durable publication, replay, persistent losses and policy binding       | ACK bounds, initial flow state, sustained pacing, loss-only progress during pause, destination-bound recovery       |
| Security              | Verified TLS/mTLS, signed policy, rollback protection, authenticated private storage              | Client API keys, early TLS validation, production guard normalization, canonical signed-wire validation             |
| Lifecycle             | Sticky failover, cooldown, connection generations and old-owner teardown                          | Uniform bounded shutdown, complete child joins, terminal error/result preservation                                  |
| Telemetry             | Packet/event counters, queue gauges, resource snapshots, route and custody diagnostics            | Exact capture boundary, owned bytes, lifetime/saturation markers, loss reasons, fault-aware health                  |

## Foundations to preserve

The existing queue implementation already distinguishes SIP fallback from final
loss and preserves TCP predecessors. Its tests cover capacity, priority,
cancellation and ordering. This work should extend those guarantees rather than
replace the queue wholesale. See
[packet buffer configuration](../../internal/pkg/capture/packet_buffer_config.go),
[priority tests](../../internal/pkg/capture/packet_buffer_priority_test.go), and
[TCP ordering tests](../../internal/pkg/capture/tcp_queue_order_test.go).

Reliable raw delivery already checks receipt signatures, producer/destination
identity and content digests before its custody commit. The event spool has
extensive tests for exclusive ownership, immutable records, uncertain commits,
checkpoints, persistent loss, corruption and symlinks. Signed policy already
validates authority, owner, revision, signer and filter contents, with durable
rollback protection. These are implemented capabilities, not missing subsystems.
See [receipt validation](../../internal/pkg/packetreceipt/receipt.go),
[raw delivery integration](../../internal/pkg/hunter/reliable_packets_integration_test.go),
[event durability tests](../../internal/pkg/hunter/eventspool/durability_test.go),
[policy validation](../../internal/pkg/filterpolicy/signature.go), and
[policy recovery tests](../../internal/pkg/filterpolicy/state_test.go).

Connection generations, sticky processor selection and cooldown are also substantial.
Existing tests cover blocked sends, stale disconnect notifications and failover
without automatic failback. Remaining lifecycle findings concern particular
boundaries, not an absence of connection ownership. See
[failover tests](../../internal/pkg/hunter/connection/failover_test.go) and
[stream ownership tests](../../internal/pkg/hunter/forwarding/stream_ownership_test.go).

## Configuration and activation

### File errors and aliases need deterministic handling

The hunter-only root retries another configuration name after any initial read
error, then ignores the final read error. A malformed selected file or an explicit
missing file can therefore become defaults or another file. Home discovery uses
`os.UserHomeDir`, without verifying the effective user's home. See
[`initConfig`](../../cmd/root_hunter.go). Equivalent root variants need the
same review when consolidating this behavior.

Complete behavior requires selecting exactly one file, failing on an unreadable
or malformed selected file, and distinguishing absence of automatic configuration
from failure of an explicit path. Shared/hunter aliases must combine complementary
leaves and reject conflicting leaves at the same priority. Today policy, packet
delivery and event analysis read different namespace forms independently; there
is no common leaf-level conflict resolver. See
[hunter configuration](../../cmd/hunt/config.go#L49),
[policy configuration](../../internal/pkg/filterpolicy/config.go#L104), and
[event configuration](../../internal/pkg/eventconfig/config.go#L131).

### Validation and effective settings are incomplete

`AutomaticEnv` alone does not provide the complete `LIPPYCAT_` prefix and dotted-key
translation. Some individual bindings exist, especially SIP capacity, but the
resource settings do not have uniform environment coverage. Permissive integer
getters also accept forms that should be rejected for counts and byte limits.
The constructor validates negative SIP capacity but can pass a negative batch
queue capacity to `make`, producing a panic. See
[environment setup](../../cmd/root_hunter.go),
[configuration reads](../../cmd/hunt/config.go#L56),
[integer parser](../../internal/pkg/cmdutil/config.go#L47), and
[queue allocation](../../internal/pkg/hunter/hunter.go#L260).

Validate the resolved configuration before capture, store opening, or retry loops:
types, positive ranges, explicit zero semantics, multiplication/duration overflow,
cross-field constraints, supported capabilities, and conflicting aliases.
Preserve valid higher-priority overrides without accepting invalid unrelated
settings. Effective configuration should identify each active limit, its units
and scope, plus settings that are configured but inapplicable.

Several concrete settings/defaults still need alignment or exposure:

| Setting                | Current behavior                                 | Completion behavior                                                                                                    |
| ---------------------- | ------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| Empty selection policy | `allow` is the application filter default        | Expose a `deny` startup default; distinguish no authoritative initial policy from an explicitly empty policy           |
| Live snaplen           | Fixed 65,535 bytes                               | `hunter.capture.snaplen` / `--snaplen`, default 262,144, accepted range 1–1,048,576; report requested/effective values |
| Shared capture payload | Packet-slot capacities only                      | `hunter.capture_payload_bytes`, default 67,108,864 bytes; regular share `floor(3 × total / 4)`                         |
| SIP promotion          | Hardcoded 65,536 flows and concatenated prefixes | Configurable 4,096-flow default, 120-second idle default, independent port/partial-prefix hints disabled by default    |
| Slow transport pacing  | Internal 25 ms defaults                          | `hunter.slow_interval_ms` / `--slow-interval-ms`, default 100 ms                                                       |
| Shutdown budgets       | Delays and internal grace periods                | Configurable 5,000 ms drain and 10,000 ms total budget, with drain no greater than total                               |
| Destination access     | No persistent access-state setting               | `hunter.destination_access`, explicit `enabled` / `blocked` state                                                      |
| Offline capture        | No user-facing hunter mode                       | Ordered files, finite pass count, ordering/pacing controls and explicit reader budgets                                 |

These defaults describe behavior to implement; they are not measured throughput,
latency or memory-performance acceptance targets.

### Ordinary live startup can succeed without working capture

The hunter capture manager creates a readiness channel only when a filter
installer is present. Ordinary capture starts asynchronously and returns success;
interface-open and BPF failures are logged inside readers. A failed BPF reader
does stop rather than forwarding without its restriction, but its failure is not
returned as a startup error. One interface can remain active while another fails.
See [capture startup](../../internal/pkg/hunter/capture/manager.go#L182),
[interface failure](../../internal/pkg/capture/capture.go#L912), and
[BPF failure](../../internal/pkg/capture/capture.go#L1153).

Extend the existing coordinated installer path into a common all-source readiness
barrier. Interface, privilege, backend and BPF errors must fail local activation,
close already-opened sources, and reach the CLI. Successful parsing or processor
retries must not advertise successful capture. TLS files and unsafe production
settings should also be validated before the capture side effects currently
started in [the hunter lifecycle](../../internal/pkg/hunter/hunter.go#L476).

## Selection and authorization

### Project effective rules before building every matcher

Shared policy filters by hunter target, and several protocol matchers check
`Enabled`. However, the common application filter builds its IP, SIP and phone
structures without a uniform enabled/target check. Its empty-policy decision
counts recognized matcher families, so an unsupported active family can collapse
into apparent emptiness and allow traffic under `allow`. Invalid IP text can be
logged and skipped instead of rejecting the whole update. See
[application filter publication](../../internal/pkg/hunter/application_filter.go#L208),
[empty-policy decision](../../internal/pkg/hunter/application_filter.go#L535), and
[shared target projection](../../internal/pkg/hunter/filtering/shared_policy.go#L130).

Use one validated effective policy for capture restrictions, application matching,
attribution and active-rule counts. Exclude disabled and other-hunter rules;
reject unsupported active types, malformed predicates and contradictory duplicate
IDs. BPF-only policy must constrain admission without inventing an identity match.
Preserve local/remote capture conjunction and OR within the remote BPF family.

### Semantic equality does not establish an uninterrupted selection lifetime

Selection proofs hash a rule's semantic definition and intentionally ignore its
description and revision. That correctly preserves authority across cosmetic edits
and equivalent renewal. However, removing and re-adding an identical rule produces
the same hash, making an old proof valid again. Empty-policy allow can similarly
regain the same hash after an intervening deny interval. See
[selection proof construction and checking](../../internal/pkg/hunter/selection_proof.go#L17)
and [existing proof tests](../../internal/pkg/hunter/selection_proof_test.go).

Bind proof to a continuous publication lifetime as well as semantics. Preserve
unchanged predicates, invalidate removed or changed predicates permanently for
old observations, and trim revoked IDs while keeping surviving original matches.
New rules must not acquire authority over old buffered bytes or a message whose
earlier bytes preceded that rule's publication. Ordinary local proof must remain
distinct from authenticated durable capture authority.

### Revalidate after queues, immediately before publication

Best-effort forwarding revalidates selected envelopes while sealing `SendBatch`.
The eventual sender serializes and sends the queued batch without repeating that
check. A rule revoked while a batch waits in memory or disk can therefore leave
selected payload eligible for later publication. Disk serialization also cannot
preserve in-memory validation callbacks. See
[batch sealing](../../internal/pkg/hunter/forwarding/manager.go#L520) and
[final send](../../internal/pkg/hunter/forwarding/manager.go#L798).

Carry reconstructable provenance through both queue tiers and validate original
selection, current destination permission and applicable authority at the final
handoff. Apply the same lifetime rules to SIP/media buffers and reliable replay,
without retagging historical bytes as newly authorized observations.

### Attribution loses independently matching IDs

IP matching stores one ID per exact address and returns either that exact match
or the deepest CIDR match. Duplicate-address rules overwrite one another and
overlapping prefixes are omitted. Phone and TLS fingerprint indexes also map a
normalized value to one ID. This preserves a boolean decision but loses distinct
purposes that selected the same packet. See
[IP indexes](../../internal/pkg/hunter/application_filter.go#L300),
[IP lookup](../../internal/pkg/hunter/application_filter.go#L1275),
[phone index](../../internal/pkg/hunter/application_filter.go#L452), and
[fingerprint indexes](../../internal/pkg/hunter/filter/tls.go#L60).

Return every independently satisfied rule, deduplicate each attribution set, and
retain the distinction between direct and inherited IDs. Regression cases need
overlapping CIDRs, duplicate normalized phone/fingerprint patterns, two matching
endpoints and mixed protocol families across scalar and accelerated paths.

### Pattern languages and normalized field views need one definition

The general glob matcher uses Unicode lowercasing and treats every star as an
operator, without an escape grammar. SIP parsing handles a literal-star escape
but does not reject other invalid escapes or internal stars. Phone normalization
extracts digits from arbitrary text instead of first constraining the identity
view. DNS/SNI matching does not consistently canonicalize a terminal dot. See
[glob matching](../../internal/pkg/filtering/glob.go#L56),
[SIP patterns and phone normalization](../../internal/pkg/filtering/pattern.go#L31),
[DNS matcher](../../internal/pkg/hunter/filter/dns.go#L57), and
[SNI matcher](../../internal/pkg/hunter/filter/tls.go#L102).

Keep SIP contains/prefix/suffix semantics distinct from whole-field domain,
host/path and email globs. Specify ASCII case handling, valid escapes, field
extraction, terminal-dot/host authority normalization, phone prefix/punctuation
rules and malformed-input rejection. Preserve case-sensitive JA4 equality and
case-insensitive JA3/JA3S equality. Run the same matching and attribution vectors
through every advertised equivalent CPU, SIMD, GPU and batch path.

### Capture-policy replacement is not uniformly transactional

Incremental updates install application matchers before attempting capture
restart. On error, the manager restores its filter slice but does not restore
the application matcher in that path. The snapshot replacement path does restore
the matcher, demonstrating inconsistent rollback behavior. See
[incremental apply](../../internal/pkg/hunter/filtering/manager.go#L424) and
[snapshot replacement](../../internal/pkg/hunter/filtering/manager.go#L502).

Validate the full candidate first, coordinate admission and retained work, then
publish one definition set. Capture installation failure must leave the previous
complete policy in force or stop admission with a visible failure. Report
rejected, pending and applied outcomes rather than equating receipt with success.

## Capture identity, queues and resource ownership

### Scope is narrower than the observations being combined

Without an admission installer, interfaces share fragment domain zero. Fragment,
SIP promotion, TCP predecessor and detector keys omit some combination of source,
VLAN and tunnel context. Identical tuples on independent observation domains can
therefore share state. Conversely, creating a full-budget IPv4 defragmenter per
installer domain multiplies a nominal aggregate budget. See
[domain allocation](../../internal/pkg/capture/admission_scope.go#L20),
[fragment keys](../../internal/pkg/capture/defrag.go#L135),
[SIP keys](../../internal/pkg/capture/sip_flow_classifier.go#L32),
[predecessor keys](../../internal/pkg/capture/tcp_queue_order.go#L19), and
[detector flow IDs](../../internal/pkg/detector/detector.go#L413).

Introduce a common observation identity covering source/interface or file epoch,
ordered VLAN identity, supported tunnel context and IP version. Unknown scope
must not borrow known-scope state. Share producer-wide reservations across scoped
owners rather than giving each a fresh copy of the total budget.

### Packet capacities do not enforce a retained-payload envelope

`PacketBufferConfig` defines packet capacities but no byte reservation. Large
packets can consume substantially more retained payload at the same occupancy,
and the output lane is another ownership stage. See
[queue configuration](../../internal/pkg/capture/packet_buffer_config.go#L13)
and [admission](../../internal/pkg/capture/capture.go#L334).

Implement shared byte accounting, the regular-lane share, and explicit output or
combined ownership bounds. Reserve before admission and release exactly once on
dequeue, demotion failure, downstream transfer, cancellation and shutdown. Count
shared allocations once and document whether decoder and transport copies have
separate budgets. Closing the merger currently cancels before draining; retained
discard needs stage-specific accounting rather than disappearing from totals.

### SIP promotion needs explicit policy and clock control

The classifier concatenates TCP payload fragments while deciding priority,
samples the first 16 map entries for eviction, resets on every SYN, and expires
only after the idle deadline. Its key lacks observation scope, and classification
uses real time even for file-derived packets. See
[classifier](../../internal/pkg/capture/sip_flow_classifier.go#L76) and
[queue classification](../../internal/pkg/capture/capture.go#L459).

Keep scheduling hints separate from application reconstruction. Default to a
complete SIP start prefix; make packet-local partial-prefix and cleartext port
hints independent opt-ins. Use deterministic least-active eviction with a stable
tie-break, expire at the deadline before refresh, and distinguish initial SYN
from SYN-ACK. Inject the appropriate live or replay clock. Existing split-prefix
promotion tests describe current behavior and need updating with this policy.

### IPv4 and IPv6 reconstruction need different amounts of work

IPv4 already has finite datagram, fragment and payload limits. Remaining
correctness gaps include ignoring a same-offset fragment without comparing
contents, accepting conflicting overlaps, constructing output headers from the
completing input, missing non-final eight-byte alignment validation, and default
eviction of existing datagrams on pressure. See
[IPv4 reconstruction](../../internal/pkg/capture/defrag.go#L220),
[validation](../../internal/pkg/capture/defrag.go#L352), and
[assembly](../../internal/pkg/capture/defrag.go#L467).

Preserve the zero-offset header, invalidate conflicting assemblies promptly,
validate alignment and terminal lengths, and reject incoming work by default
when it exceeds a resource envelope. Any eviction mode should be explicit and
accounted. Check logical expiry before accepting a fragment, independently of
physical sweep timing.

IPv6 has an unbounded datagram map and a per-datagram fragment cap rather than a
complete aggregate resource envelope. Overlap detection occurs late in assembly,
and atomic fragments pass through the same keyed state. See
[IPv6 retention](../../internal/pkg/capture/ipv6defrag.go#L49),
[fragment handling](../../internal/pkg/capture/ipv6defrag.go#L123), and
[assembly](../../internal/pkg/capture/ipv6defrag.go#L193).

Add finite producer-wide datagram, fragment, retained-byte and per-datagram limits
with separate expiry, rejection and eviction diagnostics. Validate overlaps and
atomic fragments before retaining conflicting state. Both IP families need a
monotonic live clock and replay high-water clock; wall-clock sweeps and raw
backward packet timestamps are insufficient.

### Detector and general TCP limits need consistent exhaustion behavior

Detector defaults are finite, but its Viper-backed cache and flow constructors
allow nonpositive values to disable capacity eviction. That differs from the
finite normalization in `NewWithLimits`. See
[cache limits](../../internal/pkg/detector/cache.go#L87),
[flow limits](../../internal/pkg/detector/flow_tracker.go#L79), and
[detector construction](../../internal/pkg/detector/detector.go#L36).

The event TCP analyzer flushes all active connections when its stream cap is
reached. That sacrifices existing state to admit new work. It also has hardcoded
application-buffer bounds without a shared payload/metadata envelope. See
[stream pressure](../../internal/pkg/eventanalysis/tcp_reassembly.go#L700) and
[application buffering](../../internal/pkg/eventanalysis/tcp_reassembly.go#L161).

Reject explicit unlimited settings when bounded operation is selected. Refuse
new TCP connections at quota without flushing admitted ones, expose exhaustion
separately from parser failure, and account metadata independently of payload.
Preserve the existing SIP TCP bidirectional admission quota and its
[limit tests](../../internal/pkg/voip/tcp_factory_limit_test.go).

### Link formats and offline hunter mode remain incomplete

The local gopacket `LinkType` is eight bits, which cannot represent Linux cooked
v2 value 276. Shared offline tests explicitly reject that value. Widening only
protobuf fields cannot fix the capture-to-envelope path. See
[link type definition](../../third_party/gopacket/layers/enums.go#L88) and
[format tests](../../internal/pkg/capture/offline_reader_format_test.go#L139).

Shared readers and replay infrastructure exist, but the hunter manager constructs
live interfaces. Its injectable interface hook is useful for tests and embedding;
it is not a user-facing offline mode. See
[hunter source construction](../../internal/pkg/hunter/capture/manager.go#L171).

Wire bounded PCAP/PCAPNG and compressed readers into hunter configuration and
publication. Completion includes ordered source arguments, exclusive live/file
selection, cancellable backpressure, optional timestamp pacing, finite repeats,
new pass epochs, source/section/interface/record provenance, format validation,
EOF finalization and cleanup. Use a capture-time high-water clock per pass and
reset packet-derived analysis state between passes. Adapt shared behavior where
zero currently means unlimited replay or a timestamp-less packet gets zero
instead of the current high-water time plus a synthetic marker.

## Protocol behavior

### Stream reconstruction must precede field-based selection

Event mode applies the packet processor/application filter before passing packets
to its stateful event runtime. DNS and TLS application matching parse the current
packet. A selected field split across TCP segments can therefore be rejected
before the reassembler ever sees it. See
[event admission](../../internal/pkg/hunter/hunter.go#L853),
[DNS matching](../../internal/pkg/hunter/application_filter.go#L1330), and
[TLS matching](../../internal/pkg/hunter/application_filter.go#L1492).

Separate bounded observation/reconstruction from completed-message selection.
Carry original contributing packets, direction, scope and policy lifetime into
the result. Apply this consistently to packet and event modes, including response
inheritance and rejection of positive predicates when fields remain unavailable.
Protocol port lists should guide observation without silently replacing semantic
matching or accepting opaque data as a positive field match.

### HTTP needs framing and command integration work

`hunt http` constructs the packet-local HTTP processor. That processor checks
default ports and allows unrecognized payload through even with positive
selection configured. The content filter searches path/query/User-Agent rather
than a bounded reconstructed body; body-related flags are not wired into this
path. See [command setup](../../cmd/hunt/http.go#L217),
[packet processor](../../internal/pkg/http/processor.go#L75), and
[content matching](../../internal/pkg/http/content_filter.go#L210).

The event parser is more capable, but recovers after invalid framing rather than
disabling the affected direction, and does not reject conflicting
Transfer-Encoding/Content-Length framing at that boundary. See
[HTTP stream handling](../../internal/pkg/eventanalysis/tcp_reassembly.go#L252).
Unify configured ports, framing, header/body limits, transaction correlation and
selection. Exercise segmentation, pipelining, chunking, conflicting lengths,
truncation, and positive selection on unavailable fields. Keep encrypted-content
limitations explicit in effective configuration.

Remote HTTP host/URL branches are still commented out in the common application
filter despite an existing HTTP matcher. HTTPS configuration and TLS-key
forwarder code also do not establish working hunter HTTPS content filtering:
the command sets options, but the packet processor has no connected decryptor,
and reliable raw explicitly rejects the unwired keylog side product. See
[remote HTTP gap](../../internal/pkg/hunter/application_filter.go#L354),
[HTTPS configuration](../../cmd/hunt/http.go#L142), and
[reliable-mode rejection](../../internal/pkg/hunter/reliable_packets.go#L49).
Wire authenticated matched-session key delivery and decryption before advertising
that capability, or reject the unsupported selection explicitly.

### TLS fingerprints must require complete, unambiguous input

The TLS parser can stop extension parsing at a malformed length and still compute
fingerprints, does not reject duplicate extension types there, and returns early
without fingerprints for a complete ClientHello with no extensions. Server
supported-version parsing overwrites the value later used by JA3S, so a TLS 1.3
ServerHello can hash the negotiated version instead of its legacy version. See
[ClientHello handling](../../internal/pkg/tls/parser.go#L289),
[extension parsing](../../internal/pkg/tls/parser.go#L370),
[ServerHello versions](../../internal/pkg/tls/parser.go#L424), and
[JA3S calculation](../../internal/pkg/tls/ja3.go#L52).

Require complete valid framing before fingerprinting, preserve legacy versus
negotiated version independently, and handle HelloRetryRequest explicitly.
Validate fingerprint recipes with known vectors, including GREASE, empty lists
and malformed extensions. Preserve the existing ECH offer/availability machinery;
[ECH tests](../../internal/pkg/eventanalysis/ech_test.go) show this feature is
already present. ECH does not make an unavailable inner name visible.

### Mail command modes and SMTP transactions need reconciliation

`hunt email` accepts SMTP, IMAP, POP3 and all-protocol modes, but constructs an SMTP
stream factory. The email packet processor forces body capture on regardless of
the supplied body-capture choice. The SMTP directional stream sets DATA state on
the server's `354` response while the client stream receives the body; the event
parser instead begins DATA immediately on the request. These are different,
incomplete transaction models. See
[mail command modes](../../cmd/hunt/email.go#L134),
[factory wiring](../../cmd/hunt/email.go#L253),
[body override](../../internal/pkg/email/email_packet_processor.go#L38),
[SMTP response handling](../../internal/pkg/email/tcp_stream.go#L193), and
[event DATA handling](../../internal/pkg/eventanalysis/tcp_reassembly.go#L460).

Use a bidirectional SMTP transaction state machine: accepted DATA transition,
dot unstuffing, bounded folded headers/body, envelope reset on RSET/new MAIL and
correct STARTTLS opacity. Wire the declared IMAP/POP3 analyzers or reject those
modes explicitly. Body/subject/address matching must follow enabled capture and
content limits, rather than parse or retain content implicitly.

Mail buffering also lacks a producer-wide session/byte admission envelope; its
per-session packet cap discards oldest packets, and the handler's stale-session
cleanup is a no-op. Add bounded scoped session ownership, timely expiry and
explicit loss diagnostics. Remove sender, recipient and subject from default
Info-level diagnostic output or gate them behind an explicit sensitive-output
choice. See [mail buffer](../../internal/pkg/email/tcp_buffer.go#L38),
[cleanup](../../internal/pkg/email/tcp_handler_hunter.go#L223), and
[sensitive logging](../../internal/pkg/email/tcp_handler_hunter.go#L157).

### SIP, media, SMS and general TCP need scope and ambiguity validation

SIP TCP framing, SDP/media association, selection proofs and SMS decoding already
have substantial implementations and targeted tests. Completion should retain
evidence-based association and direct selection when inherited ownership is
ambiguous. It must also close the shared lifetime, scope and final-publication
gaps described above. Relevant tests include
[SIP flow coverage](../../internal/pkg/voip/hunter_sipflow_test.go),
[media selection](../../internal/pkg/hunter/application_filter_media_test.go), and
[hunter SMS](../../internal/pkg/voip/hunter_sms_test.go).

The shared TCP engine discards overlapping retransmission bytes without comparing
their contents, and event reassembly keys do not include VLAN/tunnel scope. See
[overlap handling](../../internal/pkg/reassembly/tcpassembly.go#L1072) and
[event source keys](../../internal/pkg/eventanalysis/tcp_reassembly.go#L47).
Conflicting retransmissions must invalidate affected interpretation rather than
silently support a semantic match. Cross-scope tuple reuse must remain isolated.

Extend existing targeted negotiation and multipart tests into complete hunter
packet/event transport combinations: forked dialogs, provisional and late offers,
re-INVITE and UPDATE changes, early media, endpoint reuse and ambiguous ownership;
SMS assembly identity, duplicate/conflicting parts, expiry, resource bounds, and
selection revocation between parts. Parser presence alone cannot establish these
combinations across both output modes.

### RADIUS, SSH and DNS notices exist; reconnect and boundary coverage remain

RADIUS has typed filtering, correlation and hunter forwarding tests. However,
ordinary packet reconnect creates a new forwarding manager and RADIUS processor;
an existing test explicitly expects response association to be lost after
reconnect. That resets capture-derived interpretation for a transport-only event.
See [manager creation](../../internal/pkg/hunter/hunter.go#L1016),
[RADIUS construction](../../internal/pkg/hunter/forwarding/manager.go#L234), and
[reconnect test](../../internal/pkg/hunter/forwarding/radius_reconnect_test.go).
Preserve capture-lifetime correlation while replacing only transport ownership.

The legacy DNS tracker also has no pending-entry cap, omits transport ports and
capture scope from query identity, and uses wall-clock cleanup. Shared event DNS
reconstruction is stronger and already supports framed TCP messages. Consolidate
the legacy hunter path around bounded, scoped correlation rather than treating
these two implementations as interchangeable. See
[legacy tracker](../../internal/pkg/dns/tracker.go#L77) and
[event DNS reconstruction](../../internal/pkg/eventanalysis/dns_reassembly.go#L25).

SSH/HASSH and DNS-notice hunter paths also exist, including negotiation tests:
[SSH path](../../internal/pkg/hunter/ssh_path_test.go),
[DNS notice path](../../internal/pkg/hunter/dns_notice_path_test.go), and
[network event negotiation](../../internal/pkg/hunter/connection/network_event_negotiation_test.go).
Treat these as implemented foundations requiring end-to-end boundary validation,
not absent protocols. Validate cleartext direction/role handling, truncation,
scoped heuristic state, negotiated notice kinds and unsupported-kind loss.

### Encapsulation loses the full observation chain

The common capture path applies one VXLAN transformation followed by one ESP
transformation and replaces the packet passed downstream. It does not carry an
original-frame/derived-frame chain through that path. See
[capture transformations](../../internal/pkg/capture/capture.go#L1464).

Add bounded nested traversal, explicit supported tunnel/depth behavior and
scope-aware provenance. Preserve original bytes and link format for raw output,
identify the normalized view used for matching, and describe each derived
observation without turning it into a second original capture count.

## Transport, durability and destination access

### Sender startup needs a policy and flow-control admission barrier

The connection manager creates a forwarding manager before applying the initial
control and pending policy. Forwarding construction starts the sender immediately,
and attaching the stream releases the reliable sender's stream-readiness wait.
Queued or retained work can race initial PAUSE/policy publication; the best-effort
sender can also dequeue before stream attachment and count a drop. See
[connection setup order](../../internal/pkg/hunter/connection/manager.go#L379),
[sender startup](../../internal/pkg/hunter/forwarding/manager.go#L256), and
[stream attachment](../../internal/pkg/hunter/hunter.go#L1023).

Release data admission only after the stream, initial control and required initial
policy are installed coherently. Test pre-existing backlog with initial PAUSE,
delayed policy application and stream setup failure, rather than relying on
goroutine scheduling to maintain readiness.

### Control envelopes must be validated before any state mutation

Reliable raw receive requires both a control object and a receipt, including a
signed zero receipt for readiness. It rejects receipt-free flow messages and
receipt-only messages. It can commit receipt retirement before the ordinary
control's error/flow/ACK fields have been fully validated. See
[raw receive](../../internal/pkg/hunter/packetforwarding/client.go#L82) and
[ordinary flow processing](../../internal/pkg/hunter/forwarding/manager.go#L309).

Implement presence-aware readiness, flow-only, receipt-only and combined
envelopes. Validate version, identity, allowed field combinations, flow enum,
error and ACK semantics before changing readiness, pacing or custody. A malformed
envelope must never retire retained payload. Preserve the existing cryptographic
content/identity checks and commit-before-retirement behavior.

Event controls have related gaps: initial acceptance ignores its flow state;
unknown kinds/flow values and control errors are not uniformly rejected; cumulative
ACK goes directly to spool retirement without an upper bound against offered
history. See [acceptance](../../internal/pkg/hunter/eventforwarding/client.go#L285),
[controls](../../internal/pkg/hunter/eventforwarding/client.go#L390), and
[event retirement](../../internal/pkg/hunter/eventspool/spool.go#L742).
Bound ACK by the durable offer/history frontier while permitting a legitimate
cumulative ACK for a previous stream. Validate malformed controls atomically.

### SLOW must be a persistent admission state

Packet senders use free-running tickers. Their phase or a buffered tick does not
establish elapsed time since the last actual data admission. Event SLOW sleeps
once while handling a control, then leaves subsequent batches unpaced; it also
does not release an earlier PAUSE and delays other control handling. See
[packet pacing](../../internal/pkg/hunter/forwarding/manager.go#L650) and
[event pacing](../../internal/pkg/hunter/eventforwarding/client.go#L398).

Track persistent flow state and a monotonic last-admission deadline. Pace every
data product while SLOW, wake promptly for controls/cancellation, and preserve
the correct transition from PAUSE. Loss-only progress must remain possible while
data is paused: the raw path already separates it, but the event loop gates every
batch behind `!paused`. See
[raw loss progress](../../internal/pkg/hunter/packetforwarding/client.go#L174) and
[event pause gate](../../internal/pkg/hunter/eventforwarding/client.go#L337).

### Destination blocking is distinct from route failure

Connection setup retries authentication/permission failures through the same
candidate mechanism as ordinary route failure. There is no persistent logical
destination access state that blocks new reliable production across equivalent
endpoints and restart. See
[setup failure handling](../../internal/pkg/hunter/connection/manager.go#L350) and
[reliable admission](../../internal/pkg/hunter/reliable_packets.go#L100).

Add durable destination blocking/quarantine with a reason, stop new production
for that destination, retain historical ownership and receipt processing, and
require an explicit authenticated re-enable for the same destination. Changing
an endpoint must not bypass the block. Administrative purge needs exact committed
loss coverage and must preserve uncertainty on failed durable operations.

Reliable raw records already bind a logical destination. Event spool session
policy and manifests bind source/session/policy but lack a destination identity.
Reusing an event directory with unrelated new endpoints can therefore replay the
backlog without a corresponding destination namespace. See
[event spool identity](../../internal/pkg/hunter/eventspool/spool.go#L57) and
[event policy fingerprint](../../internal/pkg/hunter/hunter.go#L796).
Bind recovery, replay and ACK authority to an explicit authenticated logical
destination; endpoint failover is equivalent only within that binding.

## Security and wire compatibility

### Hunter client API-key authentication is missing

The hunter connection configuration has no API-key setting and creates RPCs with
plain contexts. Server-side authentication elsewhere does not provide a hunter
client credential. See
[connection configuration](../../internal/pkg/hunter/connection/manager.go#L37),
[dial options](../../internal/pkg/hunter/connection/manager.go#L553), and
[registration](../../internal/pkg/hunter/connection/manager.go#L715).

Add validated printable-ASCII credentials of 1–4,096 bytes and attach `x-api-key`
metadata to every applicable unary and streaming RPC, including reconnect,
policy/media control and event/raw streams. Reject invalid values before
connectivity and redact them before constructing errors or diagnostic output.

### Normalize production guards and validate TLS early

The production guard compares `LIPPYCAT_PRODUCTION` with the exact string `true`.
Mixed/uppercase true therefore does not activate it. TLS construction happens
after ordinary capture may already have started. See
[hunt guard](../../cmd/hunt/hunt.go#L216),
[TLS utility](../../internal/pkg/tlsutil/tlsutil.go#L91), and
[startup order](../../internal/pkg/hunter/hunter.go#L476).

Parse the production boolean consistently, validate trust roots and client
certificate/key pairing before activation, and reject insecure production
combinations immediately. The current TLS 1.3 minimum also excludes TLS 1.2-only
peers; supporting verified TLS 1.2 is a compatibility decision, not evidence of a
weaker current security floor. Keep verified TLS/mTLS mandatory for reliable raw
delivery.

### Canonical signed-wire handling needs an explicit compatibility boundary

Signatures and digests currently use deterministic protobuf encoding and local
domain-separation strings. Typed decoding can discard duplicate singular fields,
duplicate map entries, oneof ambiguity or nonminimal varints before validation.
Deterministic reserialization does not establish that the original signed input
had an unambiguous encoding. See
[policy signing](../../internal/pkg/filterpolicy/signature.go#L117),
[media signing](../../internal/pkg/filterpolicy/selection.go#L148), and
[receipt encoding](../../internal/pkg/packetreceipt/receipt.go#L44).

Implement bounded raw-wire validation before decoding signed artifacts, including
recursive depth/field/size limits and explicit unknown-field rules. Publish golden
byte/signature vectors and version the receipt/media signature inputs: existing
receipt and media prefixes are wire choices that require coordinated producer
and consumer changes, not a hunter-only substitution. Policy limits currently
allow 10 MiB / 65,536 filters; complete the tighter 4 MiB / 10,000-filter envelope
with depth 32 and 100,000-field traversal limits before allocation.

Registration also only logs an assigned hunter ID and continues using the
configured ID. Accept an identical assignment or reject an incompatible one;
never relabel retained data. See
[assignment handling](../../internal/pkg/hunter/connection/manager.go#L759).

## Shutdown and diagnostics

### Shutdown must join every owner within one total budget

The CLI waits for the hunter goroutine only when media admission is enabled;
other paths sleep for a configured delay and return, allowing deferred store
close to run without joining the hunter. Internal connection cleanup has a grace
period followed by unbounded waits. The hunter's normal exit can return nil
without preserving the terminal producer fault. See
[CLI lifecycle](../../cmd/hunt/runtime.go#L65),
[connection cleanup](../../internal/pkg/hunter/connection/manager.go#L1180), and
[hunter exit](../../internal/pkg/hunter/hunter.go#L579).

Use a common shutdown origin and total deadline. Fence capture immediately,
finalize bounded analysis, seal/drain queues within the drain budget, settle or
retain durable products, cancel and join every sender/receiver, then close
stores. Repeated stop requests must share the original deadline. Return clean,
incomplete-delivery or cleanup-failure outcomes with remaining responsibilities
identified. A timeout must not release durable ownership while an unfenced worker
can still mutate it. This includes nested heartbeat/control receivers, not only
top-level wait groups.

### Counter boundaries and availability need completion

Captured counters are incremented after dequeue, so records rejected by a full
capture queue never enter that counter. This differs from counting original
records at initial hunter ownership. Capture-lane drops live in the current
buffer; replacing the buffer can reset those components of an otherwise
cumulative lifetime. See
[packet observation](../../internal/pkg/hunter/forwarding/manager.go#L400),
[event observation](../../internal/pkg/hunter/hunter.go#L864), and
[heartbeat buffer counters](../../internal/pkg/hunter/connection/manager.go#L1376).

The stats collector aliases all generic packet drops to `batch_channel_drops`,
has wrapping atomic counters, and provides no metric epoch or saturation marker.
Its owned-byte gauge has a setter but no production updates in the reviewed
hunter path. Event-analysis errors increment both analysis loss and packet drop,
without a clear packet-output loss boundary. See
[collector](../../internal/pkg/hunter/stats/collector.go#L40),
[wire mapping](../../internal/pkg/hunter/stats/collector.go#L145), and
[event error accounting](../../internal/pkg/hunter/hunter.go#L879).

Define and instrument original capture, selected products, intentional rejection,
whole-message best-effort handoff, committed unique custody, and final local loss
as separate boundaries. Keep kernel losses and event losses separate. Count
shutdown, queue retirement, transport failure and revocation under explicit
reasons; never call successful SIP demotion a drop. Carry capture-lifetime totals
across route and buffer replacement, saturate with sticky diagnostics, and expose
metric identity, units, availability and reset lifetime. Add a controlled snapshot
barrier to compare equivalent heartbeat and batch fields without mutating state.

### Resource sampling is partly complete; fault-aware health is not

The hunter already publishes one immutable CPU/RSS/capacity/timestamp sample,
reports first CPU sample as unavailable, and accounts for visible affinity and
CPU quotas. Preserve this work. Memory-limit discovery still reads fixed cgroup
paths and caches the first result; RSS read failures become zero without an
availability distinction. See
[resource collector](../../internal/pkg/sysmetrics/collector.go),
[CPU capacity](../../internal/pkg/sysmetrics/cpu_capacity_linux.go), and
[Linux resource reads](../../internal/pkg/sysmetrics/collector_linux.go#L41).

Resolve effective memory limits across visible membership/ancestors, update them
when constraints change, and expose unavailable samples separately from measured
zero. Clamp queue/receipt ages appropriately on wall-clock changes and identify
untrustworthy recovered ages as unavailable.

Health currently derives from cancellation, current queue occupancy and a
lifetime generic-drop/captured ratio. It does not incorporate a persistent fatal
producer, authentication, authority or durability fault. Capture-lane drops are
also outside that ratio's generic-drop numerator. See
[`calculateStatus`](../../internal/pkg/hunter/connection/manager.go#L1116).
Use a fault-aware state machine with connecting, negotiating, ready,
retry/cooldown, stopping and terminal failure. A live management heartbeat must
not imply a healthy producer. Label warning numerator, denominator, scope and
sample lifetime; unavailable/zero denominators must not become invented loss
percentages.

## Completion order and verification

The following work should be organized around observable boundaries rather than
new language/runtime implementations:

- [ ] Consolidate early configuration validation and the all-source activation barrier.
- [ ] Fix effective-rule projection, transactional publication, continuous predicate lifetimes, all-match attribution and final handoff revalidation.
- [ ] Introduce shared observation identity and producer-wide payload/resource reservations; harden IPv4/IPv6 and TCP conflict handling.
- [ ] Correct raw/event control validation, ACK frontiers, persistent pacing and paused loss progress.
- [ ] Add destination-bound event recovery, persistent destination access state and client API-key authentication.
- [ ] Implement the common bounded shutdown/join path and preserve terminal failure results.
- [ ] Reconcile stream-aware protocol selection, HTTP/mail framing and TLS fingerprint correctness; complete protocol combination coverage.
- [ ] Expose configurable snaplen, cooked-v2 support and bounded offline hunter replay using existing shared readers.
- [ ] Complete metric boundaries, lifetime/availability diagnostics, resource samples and fault-aware health.
- [ ] Execute repeatable CLI, wire, restart and controlled-clock scenarios against the built hunter and processor; record source/schema revisions and outcomes.

Verification should include failures and transitions, not just successful parser
examples: malformed/overridden configuration, one failing capture source,
remove/re-add under queued work, scope collisions, every resource reservation
release path, conflicting fragments/retransmissions, malformed combined controls,
ACK beyond history, restart with retained losses, destination change/block,
PAUSE/SLOW transitions, wall-clock jumps and blocked shutdown workers. Validate
packet and event modes separately, then their combinations with shared policy,
reliable storage and failover.

No universal packet rate, CPU/RSS ceiling, soak duration or benchmark gate is
introduced here. Performance measurements can inform engineering choices after
correctness boundaries and configured limit enforcement are observable.
