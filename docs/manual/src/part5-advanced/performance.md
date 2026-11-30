# Performance Optimization {#performance-optimization}

lippycat ships with sensible defaults, but production deployments often benefit from tuning. This chapter walks through the performance levers available — starting with TCP performance profiles (the easiest win), progressing through GPU acceleration and pattern matching algorithms. Each section builds on the capture and distributed concepts covered in Parts II and III.

## IPv4 Fragment Reassembly {#ipv4-fragment-reassembly}

The `ipv4_defrag` datagram, fragment and payload limits cover all capture domains in one live activation or all input files in one ordered pass. Defaults are `max_datagrams: 4096`, `max_fragments: 16384`, `max_payload_bytes: 16777216`, `max_fragments_per_datagram: 128`, `stale_age: 30s` and `sweep_interval: 5s`. Omitted keys select the existing defaults. YAML and environment counts must be positive decimal integers; durations must be positive Go duration strings. Explicit zero, negative, null, fractional, boolean, collection, empty or overflowing values fail before activation. Environment values precede YAML. Typed embedding configurations retain zero-for-default behavior. Environment names use `LIPPYCAT_IPV4_DEFRAG_` followed by the uppercase key, for example `LIPPYCAT_IPV4_DEFRAG_MAX_DATAGRAMS`. Each datagram also has its own fragment cap. Separate capture domains and file arguments keep independent datagram identities within the shared limits. Process memory also includes allocations outside fragment retention.

When a limit is reached, the incoming fragment is rejected without evicting admitted datagrams. Exact duplicate intervals with identical bytes and terminal status consume no additional retained slots or bytes and do not refresh idle age. Partial overlaps are accepted only when all overlapping bytes agree. Conflicting bytes, contradictory final bounds and malformed fragments with a valid datagram key invalidate that datagram and release its retained state. Non-final payloads must be positive multiples of eight; final payloads of one through seven bytes remain valid.

Expiry occurs at the configured idle deadline before lookup, even between maintenance sweeps. Ordered file readers advance a nondecreasing capture-time high-water mark for every valid input record, including records excluded by BPF. The shared libpcap loop advances it for each visible offline record. Backward timestamps cannot restore expired fragments. Live reassembly uses the live clock. Rebuilt IPv4 views preserve the owned zero-offset header, including options and padding; timestamp and link framing describe the completing frame, rather than every contributing frame.

IPv4 reassembly telemetry separates observed fragment attempts, completed datagrams, rejected incoming fragments, expired datagrams and in-flight state. The capacity-eviction field remains for compatibility but this admission policy does not increment it. Expiry counts removed incomplete datagrams; duplicates remain observed attempts. The legacy `ip_fragments` and `reassembled` counters mix IPv4, IPv6 and disabled-reassembly traffic, so their ratio does not measure completeness. Rising rejection or expiry alone cannot locate upstream packet loss.

## IPv6 Fragment Reassembly {#ipv6-fragment-reassembly}

IPv6 reassembly uses one retention pool per capture activation or ordered input pass. Capture domains and file arguments have separate correlation maps; adding a scope does not multiply the budget. Defaults are 4,096 retained datagram slots, 16,384 fragment copies, 16 MiB retained payload and 8,192 fragments per datagram, with a 30-second idle deadline. Retained zero-offset extension headers count toward payload bytes. These bounds cover retention, not total process memory.

Exact duplicate ranges add no retention and do not refresh expiry. Every other overlap is rejected, including byte-identical partial overlap. Conflicts or malformed fragments invalidate the retained datagram, release its payload and keep a bounded conflict barrier until its prior deadline. Rejected traffic cannot renew the barrier. Datagram slots include barriers. Incoming work at quota is rejected without evicting another scope.

When reconstruction is enabled, atomic IPv6 fragments are processed independently. A matching identification value cannot make an atomic fragment complete or invalidate queued fragments or barriers; retention pressure does not suppress atomic processing. Capture with reconstruction disabled preserves original frames, including atomic fragments. The zero-offset fragment supplies the IPv6 header, extension prefix and protocol choice; capture time and link framing describe the completing frame. File readers advance shared capture-time expiry before BPF. Live maintenance does not use wall time to expire offline queues, and backward timestamps cannot restore expired state.

Closing a scope releases its reservations and fences late state or clock updates without closing siblings. The common `ipv6_defrag` YAML section accepts `max_datagrams`, `max_fragments`, `max_payload_bytes`, `max_fragments_per_datagram` and `stale_age`. Environment names use `LIPPYCAT_IPV6_DEFRAG_` followed by the uppercase key, for example `LIPPYCAT_IPV6_DEFRAG_MAX_PAYLOAD_BYTES`. Environment values precede YAML; omitted keys retain defaults. Counts must be positive decimal integers and the idle age a positive Go duration string. Explicit zero, negative, null, malformed or overflowing values fail before activation. No dedicated flags or eviction policy are added. Applications embedding capture can override typed limits with `IPv6DefragConfig`, `CaptureOptions.IPv6Defrag` and `WithIPv6DefragConfig`; typed zero values retain their default meaning. Local pool snapshots and `IPv6 defragmenter heartbeat` distinguish attempts, completed datagrams, atomic packets, rejected fragments, expired entries and retained state. Retained datagram slots and expiry counts include conflict barriers.

For both IP families, rejection snapshots report one primary reason per counted rejected fragment attempt: `malformed`, `overlap_conflict`, `header_conflict`, `terminal_conflict`, `invalidated`, `datagram_limit`, `fragment_limit`, `payload_limit` or `datagram_fragment_limit`. The first failing check in the existing validation and admission order supplies the reason. IPv6 overlap rejection includes identical partial overlaps; IPv4 accepts partial overlaps whose shared bytes agree. Duplicates, completion, idle expiry and explicit scope cleanup remain separate outcomes. Rejection totals and reason counters saturate at `18446744073709551615`; a sticky `saturated` flag marks lower bounds. Retained gauges keep their existing meaning.

The shared capture loop includes `ipv4_rejection_reasons` and `ipv6_rejection_reasons` in its session heartbeats. Local Statistics shows both IP families, retained gauges and nonzero reasons. Each IP family reports one snapshot of its shared retention pool, including outcomes from retired scopes. Offline readers publish one final `Offline fragment diagnostics` log for each physical pass with fragment reassembly work, including failure or cancellation. Final counters include retired file readers; retained gauges are zero after cleanup, which does not count as expiry. Prepared index replay does not count fragment work again. Watch-file Statistics preserves this final global input summary across analysis revisions, independently of the current query. These diagnostics are separate from raw packet loss. Incoming fragments are rejected at capacity; configurable eviction remains unsupported.

Remote hunter and tap status carries version 1 fragment snapshots through management heartbeats and processor status/topology. An absent snapshot, unknown version/mode or empty capture epoch means unavailable; a qualified snapshot can report measured zero. The capture epoch belongs to the physical activation/pass and is independent of source counter epochs and connection replacement. Snapshots replace previous values; do not sum polls, topology copies, families or epochs. Mode `live` shows last-sampled owner state, including the final sample before retirement; it is not a freshness or readiness guarantee. Mode `offline_final` contains cumulative pass outcomes with retired zero gauges. Remote Statistics and Nodes show each hunter separately. Rejection saturation qualifies only rejected-attempt totals and reasons. Packet-batch status does not carry this breakdown, and the counters do not change flow control or raw packet loss.

## TCP Performance Profiles {#tcp-performance-profiles}

TCP performance profiles are pre-tuned parameter sets that configure 17-19 internal settings in one flag. They control TCP reassembly behavior, memory allocation, buffer strategies, and I/O threading. Unless you have specific requirements, choosing the right profile is the single most impactful optimization you can make.

### Choosing a Profile {#choosing-a-profile}

Set the profile with `--tcp-performance-mode` on commands that perform local SIP-over-TCP reassembly. `sniff voip` uses `balanced`, `throughput`, `latency`, and `memory`; `tap voip` uses `minimal`, `balanced`, `high_performance`, and `low_latency`.

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 --tcp-performance-mode balanced
```

For `tap voip`, the four profiles target different operating points:

|                     | Minimal | Balanced | High Performance | Low Latency |
| ------------------- | ------- | -------- | ---------------- | ----------- |
| **Memory limit**    | 25 MB   | 100 MB   | 500 MB           | 200 MB      |
| **Max buffers**     | 500     | 5,000    | 20,000           | 2,000       |
| **Batch size**      | 8       | 32       | 64               | 1           |
| **I/O threads**     | 1       | NumCPU   | NumCPU x 2       | NumCPU      |
| **Buffer strategy** | Fixed   | Adaptive | Ring             | Fixed       |
| **Backpressure**    | Yes     | Yes      | No               | No          |
| **Auto-tuning**     | No      | Yes      | Yes              | No          |

**Minimal** — For embedded devices (Raspberry Pi), test environments, or deployments with fewer than 10 concurrent calls. Uses fixed-size buffers and a single I/O thread to stay under 25 MB RAM. Backpressure is enabled to prevent memory exhaustion.

**Balanced** (default) — The right choice for most production deployments handling 10-100 concurrent calls with 2-8 GB of available RAM. Adaptive buffer sizing and auto-tuning let it adjust to traffic patterns at runtime.

**High Performance** — Data center deployments handling 100-1,000+ concurrent calls. Ring buffers, doubled I/O threads, and disabled backpressure maximize throughput at the cost of higher memory usage (up to 500 MB). Larger batch sizes increase per-packet latency slightly.

**Low Latency** — Real-time analysis, fraud detection, or call quality monitoring where sub-second processing matters. Batch size of 1 means every packet is processed immediately. Auto-tuning is disabled to keep behavior predictable.

### Overriding Individual Parameters {#overriding-individual-parameters}

Profiles set a baseline. You can override any individual parameter on top:

Use the balanced profile with more buffers for a bursty network:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 \
  --tcp-performance-mode balanced \
  --max-tcp-buffers 10000
```

Use the high-performance profile with backpressure re-enabled for safety:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 \
  --tcp-performance-mode throughput \
  --enable-backpressure
```

Use the memory profile with a longer stream timeout for slow SIP dialogs:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 \
  --tcp-performance-mode memory \
  --tcp-stream-timeout 300s
```

The same parameters work in YAML configuration files:

<!-- i18n:skip -->

```yaml
voip:
  tcp_performance_mode: "balanced"
  max_tcp_buffers: 10000
```

### Selecting a Profile for Distributed Nodes {#selecting-a-profile-for-distributed-nodes}

In a distributed deployment ([Chapter 6](../part3-distributed/architecture.md)), hunters and processors have different tuning needs:

- **Hunters** use SIP TCP idle-timeout tuning and processor-managed filters, but do not expose `--tcp-performance-mode`.
- **Processors** receive already-reassembled packets over gRPC, so the TCP profile primarily affects any local capture the processor may do (relevant in tap mode, [Chapter 9](../part3-distributed/tap.md)).
- **Tap nodes** combine both roles. Match the profile to the local traffic volume.

### TCP Reassembly Shards in Tap Mode {#tcp-reassembly-shards-in-tap-mode}

`tap voip` uses one TCP reassembly shard by default. This preserves the
single-assembler behavior and is also the rollback setting. On systems where
profiles show the assembler is the bottleneck, independent TCP connections can
be spread across cores:

<!-- i18n:skip -->

```bash
sudo lc tap voip -i eth0 --tcp-reassembly-shards 4 --insecure
```

Both directions and every packet of a connection are routed to the same shard,
so per-flow ordering does not change. The global buffered-page limit is divided
among the shards rather than multiplied, and the per-connection limit remains
unchanged. Telemetry reports the sum of reassembly gaps and bounded-retention
releases from all shards. Each shard does add an assembler and stream pool, so
compare packets/s, CPU, heap, allocations, gaps, and every capture/stream drop
counter with shard counts `1`, `2`, `4`, and `8` under a representative flow
mix. Tune `processor.detection_workers` alongside the shard count; extra shards
cannot help if too few workers feed them. Return to `--tcp-reassembly-shards 1`
if resource use or integrity telemetry regresses.

### General TCP Analysis Admission {#general-tcp-analysis-admission}

The shared event-analysis runtime used by hunter event forwarding and processor/tap protocol analysis bounds admitted TCP connections. When its connection quota is full, it refuses a new connection without flushing admitted HTTP, TLS, DNS, SMTP or SSH streams. Both directions share one slot. Only actual stream creation reserves a slot; unmatched teardown controls do not. A replacement connection on a reused tuple retires its predecessor before reserving the new generation. Completion, idle expiry, EOF and runtime reset release slots through the normal assembler lifecycle.

The internal `MaxReassemblyStreams` setting inherits the resolved connection limit when omitted (100,000 by default). `Stats.ReassemblyRejected` counts refused admission attempts, including repeated attempts for the same unadmitted connection. It is not a unique-connection count or evidence of raw packet loss. Tap includes these refusals in its existing aggregate analysis-loss status. This limit is separate from SIP buffered-stream limits, out-of-order page limits and application payload/metadata retention; a connection-count cap alone is not a complete memory bound.

General event analysis charges HTTP control, pending headers and EOF projections to `events.reassembly.max_retained_bytes` before allocating their conservative connection workspace. Both directions share one claim, retained through synchronous completion callbacks. SSH parser workspace also consumes this shared allowance alongside its existing protocol limits. Sources compete for the same budget; refusal preserves already admitted connections. Retirement, integrity failure and runtime reset release the claims. Dedicated HTTP analysis keeps its existing reservation without charging it twice. These logical reservations do not measure heap usage or RSS.

SIP buffered-stream admission uses the same refusal mechanism when its configured stream cap is full or its factory has closed. Rejected attempts retain no native connection or discard stream, and later packets can retry when capacity returns. The shared SIP slot counter still covers both directions and all reassembly shards. Existing `voip.max_streams` / `--tcp-max-streams` settings and their zero-for-unlimited behavior are unchanged. Repeated refusals can increment stream-drop diagnostics more than once for a connection; these diagnostics do not measure unique network loss.

### TCP Integrity Boundaries {#tcp-integrity-boundaries}

Native hunter SMTP reader queues, copied chunks and retained sequence-range arrays reserve the existing content, session and aggregate byte allowances before allocation. A blocked pipe write or a parser checkpoint that retains part of a chunk keeps its backing charged until the last reference is released. Even the fixed queue cost can refuse admission under a small budget; the first abort remains visible. Native POP3 and IMAP retain pending semantic evidence after an independently IP-selected original is published, until all pending metadata dependencies release it. Evidence outside unambiguous TCP serial ordering aborts the affected generation. These guarantees do not account for every allocation in every parser.

Capture assemblers compare incoming TCP payload with queued and `KeepFrom`-retained bytes before modifying or delivering them. Identical overlaps remain nonduplicating. A differing overlap rejects the entire incoming segment, releases retained pages in both directions and fences that connection generation. Later payload cannot revive it or refresh its failed-state age; teardown, idle expiry, EOF or a distinct opening SYN eventually retires it. Payload sequence positions consistently account for SYN and wrap from `0xffffffff` to zero.

This comparison covers native queued/`KeepFrom` bytes, general per-direction framing and copied TLS payloads, pending close-delimited HTTP headers and TLS record headers, SSH partial framing and banners needed for pending terminal events, and live/offline SIP framing. Sequence ranges follow original wire bytes through parser copies, buffer compaction, read-ahead, normalized SIP lines, replay and recoverable gaps. Semantic admission or discard releases the corresponding ranges; completed observations do not create retransmission history.

The CLI HTTP reader pipeline separates TCP directions and retains original queued, copied and parser-held bytes until an explicit consumption or handler checkpoint. Header and body-preview evidence remains comparable while discarded body tails are released. Its configured worker cap counts each directional parser; reverse-direction refusal leaves the admitted half healthy. The typed factory setting `MaxHeaderBytes` bounds start lines, headers and trailers together (default 1 MiB), independently of streamed body length. Shutdown closes and joins reader pumps, copy workers and parser workers; replay drains normal EOF before cancellation.

In `hunt http`, file replay ages retained HTTP state from the nondecreasing effective observation clock, including the final valid input record even when BPF excludes it. Backward physical timestamps do not shorten retention, and paused replay is not aged by wall time. Original packets keep their captured timestamps and bytes; HTTP request/response timing and connection-generation freshness use physical timestamp evidence separately. At the idle deadline, unfinished framing and close-delimited responses lose completion authority before native buffers receive EOF. An inactivity timeout cannot manufacture a completed response or revoke previously completed packet contributions. Normal source EOF still permits valid close-delimited responses to complete.

SMTP/IMAP/POP3 and multiprotocol email factories now use the same directional ownership, serialized worker admission and joined shutdown. Their typed `MaxPendingBytes` setting defaults to 1 MiB per pending parser frame or transaction. SMTP retains raw MAIL/RCPT and client DATA evidence until completion or reset, including content omitted from previews; oversized pending transactions abort. IMAP validates literal sizes and consumes exactly that many original bytes, preserving binary content, CRLF and following responses. POP3 pairs commands and responses in native capture order despite worker scheduling, distinguishes single-line LIST/UIDL replies, and retains command/content evidence through multiline completion. SASL continuations remain part of AUTH rather than becoming additional commands. Command queues and capture-order markers are bounded separately within the configured parser envelope; these local bounds do not replace producer-wide accounting.

General SMTP analysis retains original MAIL/RCPT and pending DATA command, header, framing and body evidence inside the existing shared 1 MiB connection envelope. An oversized pending transaction now aborts interpretation rather than accumulating unverifiable streamed counters. MAIL replacement, RSET, QUIT and local DATA completion release transaction metadata and evidence. Aggregate payload/contributor/metadata accounting remains incomplete. A successful comparison does not verify released history or every retransmission. Original captured packets remain separate from derived semantic interpretation.

Detected conflicts clear incomplete protocol state before normal completion can emit a result. General framing separates both TCP directions while sharing the existing connection framing and TLS handshake byte limits, including their pending HTTP/TLS headers. General HTTP/TLS/SMTP/DNS framing stops after a known unrecoverable gap, and SSH preserves its directional terminal-gap behavior. Live and offline SIP keep their existing bounded gap resynchronization, but a conflicting overlap permanently fences both directions of that generation. Handler handoffs admitted before the fence may finish; later handoffs and rearm are blocked. A blocked admitted handler can keep bounded read-ahead alive until its worker returns; clearing comparison entries does not free those allocations or release worker ownership early. Generic pipe readers also abort on queue loss, and reader closure releases an idle or blocked pump. HTTP requires complete supported header/body framing even with body previews disabled; an integrity error cannot act as ordinary EOF for a close-delimited response.

Local assembler snapshots expose `ConflictingOverlapEvents` and `ConflictingOverlapBytes` (differing bytes reported by the first detecting owner, not the full rejected segment or a sum across duplicate native/application copies). General analysis exposes `ReassemblyAborts`; SIP exposes `ConflictingOverlapAborts`, and offline SIP exposes `IntegrityFaults()`. These count integrity boundaries, not unique raw packets lost. Tap includes general semantic aborts in aggregate analysis-loss status. Payload/contributor accounting and complete remote integrity telemetry remain separate work.

Hunter SMTP packet retention belongs to one capture processor, with exact observation-scope and capture-policy namespaces in the native TCP key. Missing interface/file facts are filled individually from the original capture record; an explicit observation domain groups physical mirrors while preserving file, producer, epoch and encapsulation identity. Each native generation has a private buffer owner, so a delayed callback cannot drain a replacement. Default limits are 1,000 sessions, 100,000 retained packets and 64 MiB of captured bytes in total; each session permits 1,000 packets, 8 MiB of captured bytes and 1 MiB of detached content metadata. The idle timeout is 60 seconds. These local limits remain charged while forwarding leases use original packets, including after expiry or shutdown; they do not replace producer-wide metadata/backing-allocation accounting.

Native hunter SMTP parser buffers also consume the existing mail-store aggregate, session and content metadata allowances. Reservations precede line parsing, folded-header replacement, retained envelope and recipient copies, body-preview growth and completion handoff. Replacement storage is charged while the old allocation remains live, and callbacks retain their charges until they return. Capacity refusal aborts the affected generation without publishing partial message metadata. Reset, EOF, cancellation and integrity failure release parser ownership. These limits keep their current defaults; general event SMTP and other mail parsers still require separate aggregate accounting.

Mail retention rejects incoming work at capacity without evicting other sessions or silently removing oldest packets. Overflow or integrity failure clears incomplete raw retention and reports known packet loss. Native pages are retired without reentering the assembler; a bounded failed-generation barrier still rejects old payload and the same opening SYN until teardown, a distinct opening SYN or the original idle deadline. Failed input cannot refresh that deadline. Live expiry uses the owned clock; replay uses capture-time high water, so backward timestamps and wall time cannot revive or prematurely expire replay state. Forwarding preserves original capture provenance and uses the current producer policy checks. Body previews require explicit capture enablement; sender, recipient and subject values are absent from default hunter diagnostics. Session/packet/byte/expiry/abort gauges and counters are owner-local; analysis notices and known queue losses remain separate from transport failure accounting. SMTP, POP3, IMAP and combined hunter packet modes share these bounded original-packet and selection owners; POP3, IMAP and combined event modes are unsupported.

SMTP reader factories and the hunter share bounded control state observed in native TCP delivery order, before parser workers run. A DATA completion requires a captured, correctly associated 354 reply before message content; rejected or unavailable approval cannot authorize a message. Dot transparency and folded headers affect decoded metadata while original bytes remain retained for integrity comparison. A successful STARTTLS reply ends plaintext parsing and hunter mail retention; later encrypted bytes cannot satisfy content filters. The same control rules govern general event SMTP reconstruction; completed-message SMTP event selection remains separate work. POP3 hunter packet mode classifies commands and replies in capture order, selects completed `RETR`/`TOP` messages, and ends plaintext interpretation after a successful `STLS` reply. IMAP hunter selection requires an unambiguous captured literal and tagged `OK`, with mailbox context from successful `SELECT`/`EXAMINE`. AUTH continuations remain control traffic; successful IMAP `STARTTLS` ends plaintext interpretation.

General event SMTP reconstruction retains authorizing server replies, including provisional multiline replies, alongside client command and DATA evidence. Partial or filtered approval contributes conservative provenance to completion while the final client byte supplies its timestamp. Synchronous parsing queries approval without waiting under the runtime lock. Input, retained raw evidence and control representation share the existing 1 MiB connection framing budget; transformed preview and metadata backing allocations still require broader accounting. Captured SYN/SYN-ACK establishes direction on custom ports; ambiguous captures without reliable role evidence remain unavailable. Late SMTP classification after earlier unclassified payload is refused because its original cross-direction control order is unavailable. Implicit TLS ports and successful STARTTLS cannot produce plaintext SMTP fields.

General event reassembly and hunter SMTP now use exact local observation keys with original network endpoints. Length-delimited source fields preserve producer, epoch, file argument/section/interface, known-zero identifiers and ordered VLAN/VXLAN/ESP facts. An explicit observation domain groups physical mirrors while retaining logical input and encapsulation identity. Private layer fields are encoded explicitly rather than being lost through generic JSON serialization. These keys are local provenance identities, not wire formats or authorization grants.

### SIP Capture Priority and Its Limits {#sip-capture-priority-and-its-limits}

The capture buffer gives recognized SIP signaling a separately sized priority lane. In automatic mode (`sip_buffer_size: 0` or `--sip-buffer-size 0`), its packet capacity matches the regular capture buffer. A positive value is an explicit override: larger values add bounded-burst headroom and consume more memory, while smaller values reduce memory and allow demotion sooner.

TCP scheduling promotion starts with a complete, recognizable SIP start line in one packet. It protects later segments in both directions, including connection controls, without concatenating TCP payloads or replacing application reassembly. The default pool holds 4,096 promotions across all scoped flows in one capture buffer, with a 120-second idle timeout. Equal activity times evict the earliest insertion; otherwise capacity evicts the least recently active promotion. Unrecognized traffic does not allocate promotion state.

SIP priority and TCP queue ordering use the capture interface and the ordered VLAN and tunnel path. Two mirrored interfaces can share scheduling state when they have the same explicit observation domain and path. A SIP start on another VLAN cannot promote a continuation or hold it behind an unrelated handshake.

Hunter and tap expose `--sip-priority-promotion-max-flows` and `--sip-priority-promotion-idle-timeout` for positive limits. Optional `--sip-priority-partial-prefix-hints` recognizes only a packet-local TCP prefix; `--sip-priority-port-hints` recognizes nonempty TCP/UDP payloads on `--sip-priority-cleartext-ports` (default: `5060`). Both hints default to false. An explicit empty port list disables port matching. These hints affect scheduling only and never grant selection or output permission. Without a qualifying start or enabled hint, midstream and split-start packets remain in the regular lane; a later complete start can promote the connection.

Expiry occurs at the idle deadline before classification. Payload on an existing promoted flow refreshes activity; ACK-only traffic does not. An initial SYN resets tuple state, while SYN-ACK preserves it. FIN/RST is classified before removing state. Supplied capture epochs, observation domains, file identities and encapsulation separate scheduling keys; physical mirror interfaces in the same supplied domain share them. File packets use capture time, live packets use the live clock, and backward timestamps cannot revive expired promotion. Reading telemetry does not advance this clock.

The priority lane is bounded, not a lossless guarantee. When it is full, a
recognized SIP packet falls back to the regular lane. If both lanes are full,
the packet is rejected and counted as a SIP capture-buffer drop; regular-lane
overflow is counted separately. These counters distinguish which lane lost the
packet, but they do not by themselves identify an upstream network or kernel
cause. If SIP drops increase, reduce offered traffic with a BPF filter, increase
downstream service capacity, or investigate the other named capture and
processing loss stages before assigning a root cause.

`sip_priority_classified` is the inclusive number of packets recognized and
routed through the SIP-priority path. It includes packets accepted by that lane,
packets counted by `capture_buffer_sip_demotions` after falling back to the
regular lane, and packets counted by `capture_buffer_sip_drops` after both input
lanes reject them. Demotions indicate degraded priority service.
`capture_buffer_sip_drops` counts refusal after both input lanes reject the packet;
it is not a deduplicated total across capture and downstream loss stages.

Capture heartbeat `packets_processed` counts logical outputs handed to the packet-buffer admission path, including refused admissions; it is separate from original backend records. Reconstruction can change that population. Backend receive, kernel-drop and interface-drop counters keep their backend scope, and their observations may overlap. None supplies a universal denominator for downstream, analysis or TUI detail losses. Hunter capture-buffer loss accumulation follows each buffer lifetime and samples its final joined tail, so replacing a buffer or ending before the next maintenance tick does not discard that buffer’s remaining refusal counts.

## Detector Capacity and Retention {#detector-capacity-and-retention}

The protocol detector defaults to 100,000 active flow contexts and 100,000
cached results. Configure the bounds independently:

<!-- i18n:skip -->

```yaml
detector:
  max_flows: 100000
  max_cache_entries: 100000
  max_sip_ip_pairs: 100000
```

When a new key arrives at a full structure, the detector evicts an oldest 10%
batch (at least one entry), then admits the key. This hysteresis avoids paying
for eviction on every subsequent insertion. Flow victims have the oldest last
activity; cache victims expire soonest. Capacity pressure is consequently a
retention signal, not proof that packets were dropped.

Lowering `detector.max_flows` reduces memory and the size of an individual
eviction pause, but preserves protocol history for fewer flows. Under a working
set larger than the cap, reclassification increases and a quiet long-lived flow
can lose state. A higher cap improves retention and reduces eviction frequency
at the cost of memory and larger 10% batches. `detector.max_cache_entries` has
the same memory-versus-reclassification tradeoff. All three detector limits
must be positive decimal integers; zero, negative, null, fractional, malformed
and overflowing values stop bounded command startup before capture or output.

The documented environment variables `LIPPYCAT_DETECTOR_MAX_FLOWS`, `LIPPYCAT_DETECTOR_MAX_CACHE_ENTRIES` and `LIPPYCAT_DETECTOR_MAX_SIP_IP_PAIRS` take precedence over YAML. Missing settings retain the established defaults. Limits are immutable for a detector lifetime; changing an initialized shared detector's limits is rejected rather than silently using earlier values.

Indexed file analysis owns a separate fixed profile with 100,000 entries for each structure. The runtime settings above do not reconfigure that profile. File startup validates the settings without creating an unused shared detector; the owned analysis detector shuts down when indexing ends.

Detector diagnostics appear separately in the remote TUI statistics for each hunter and local tap. Entries and capacities are gauges; removals and pressure episodes are cumulative counts; last eviction size and duration are single-episode snapshots. A SIP pressure episode is one full insertion requiring capacity reclamation, distinct from the number of pairs removed or expired. Older sources may omit SIP pressure episodes; this is unavailable, while an explicit zero is measured zero. An uninitialized detector is unavailable, and diagnostic polling never initializes it. These values do not contribute to packet loss or node-health calculations.

Tune against representative high-cardinality traffic and change one cap at a
time. A good setting makes resident memory plateau without recurring pressure
on every heartbeat or worsening capture loss.

### Acceptance Criteria {#acceptance-criteria}

Production release evidence must cover sustained-at-cap flow and cache
benchmarks at 1,000, 10,000, and 100,000 entries and a concurrent detector
worker benchmark. Between batch events, steady-state insertion must not scale
linearly with cap. At the 100,000-entry default, an eviction batch must complete
within **100 ms** on each supported production hardware class. This is the
packet-buffer latency budget corresponding to the default hunter/tap batch
timeout.

Record average throughput, tail insertion latency, and eviction-batch latency.
The 100 ms wall-clock result is release evidence tied to the host, toolchain,
build, worker count, and fixture; it is not a portable CI threshold. CI should
instead enforce cardinality scaling and allocation behavior.

### Capacity Telemetry {#capacity-telemetry}

Detector telemetry appears below `HunterStats.detector` in each heartbeat; tap
uses the same fields for its local source. SIP-pair entries/capacity, TTL removals,
capacity removals and optional pressure episodes remain separate diagnostics:

| Fields                                                              | Semantics                        |
| ------------------------------------------------------------------- | -------------------------------- |
| `flow_entries`, `cache_entries`                                     | Current gauges                   |
| `flow_evictions`, `cache_evictions`                                 | Cumulative capacity evictions    |
| `flow_expired_removals`, `cache_expired_removals`                   | Cumulative TTL removals          |
| `flow_pressure_episodes`, `cache_pressure_episodes`                 | Cumulative eviction-batch events |
| `flow_last_eviction_duration_ns`, `cache_last_eviction_duration_ns` | Latest batch duration snapshots  |
| `flow_last_eviction_batch_size`, `cache_last_eviction_batch_size`   | Latest batch-size snapshots      |

Counters are monotonic for one detector lifetime and reset when a new detector
or capture process starts. Heartbeats are snapshots, so do not sum a counter
across successive reports. Calculate non-negative per-source deltas and treat a
lower value as a reset. For a fleet view, sum latest gauges per source and sum
per-source counter deltas over the same interval. Account for sources joining
or leaving the aggregate, and keep flow and cache values separate.

The last eviction duration and last batch size describe the most recently
completed event and replace their previous values. Do not sum or rate these
last-event fields. Retain samples externally if a mean, maximum, or tail
latency matters.

Trend `flow_last_eviction_duration_ns` while entry gauges remain near their cap.
At the default 100,000-flow cap, batching improves throughput and total lock
work but observed individual flow-eviction episodes have held the exclusive
lock for 27-44 ms, compared with roughly 7 ms before batching. Lower
`detector.max_flows` when that pause is too large for the workload; reverting to
per-insertion full-map eviction restores the throughput regression. Correlate
detector pressure with packet-buffer occupancy and named drop counters.

## GPU Acceleration {#gpu-acceleration}

GPU acceleration speeds up capture-side application-filter matching against values already extracted by the protocol parsers. It does not parse SIP or extract Call-IDs; those operations remain on the CPU.

### Backend Selection {#backend-selection}

lippycat probes available backends in priority order and selects the best one, as shown in {{#figure fig-gpu-backend-selection}}:

<!-- i18n:skip -->

<figure id="fig-gpu-backend-selection">

<!-- i18n:skip -->

```mermaid
flowchart LR
    Auto["--gpu-backend auto"] --> CUDA{CUDA\navailable?}
    CUDA -->|Yes| UseCUDA[Use CUDA]
    CUDA -->|No| SIMD["Use CPU SIMD\n(always available)"]
```

<figcaption>Automatic GPU backend selection.</figcaption>

<!-- i18n:skip -->

</figure>

Select a backend explicitly or let auto-detection choose:

Auto-detect the backend (recommended):

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 --gpu-backend auto
```

Force CUDA:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 --gpu-backend cuda
```

Force CPU SIMD:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 --gpu-backend cpu-simd
```

Disable acceleration entirely:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 --gpu-backend disabled
```

For `sniff voip`, `hunt`, and `tap`, these GPU flags are registered only in CUDA builds. `watch live` exposes its own GPU flags in standard builds.

### Backend Requirements {#backend-requirements}

| Backend      | Hardware                                   | Software                               | Status                  |
| ------------ | ------------------------------------------ | -------------------------------------- | ----------------------- |
| **CUDA**     | NVIDIA GPU, Compute 6.0+ (Pascal or newer) | CUDA Toolkit 11.0+, nvidia-driver 470+ | Build with `-tags cuda` |
| **CPU SIMD** | Any x86_64 CPU                             | None (built-in)                        | Always available        |

The CPU SIMD backend uses AVX2 instructions when available, falling back to SSE4.2. It requires no special hardware or drivers and performs well on modern CPUs.

The `opencl` value remains accepted for configuration compatibility, but the OpenCL backend is not implemented. Auto-detection skips it, and an explicit selection falls back to CPU matching after initialization fails.

### Benchmark Results {#benchmark-results}

Benchmarks measured on Intel i9-13900HX with 64 packets per batch:

| Operation                                                                                                                                                                                       | Throughput   | Per-Packet Latency |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------ | ------------------ |
| Pattern matching (GPU batch)                                                                                                                                                                    | 29.7 Kpkts/s | 525 ns             |
| Pattern matching (CPU SIMD)                                                                                                                                                                     | 29.9 Kpkts/s | 530 ns             |
| CPU SIMD performance is comparable to GPU batching at moderate packet rates. Treat these pattern-matching microbenchmarks as comparative figures rather than end-to-end SIP parsing throughput. |

### Batch Size Tuning {#batch-size-tuning}

Batch size controls the trade-off between throughput and latency:

For low-latency, real-time monitoring:

<!-- i18n:skip -->

```bash
--gpu-batch-size 256
```

For balanced, general production use:

<!-- i18n:skip -->

```bash
--gpu-batch-size 1024
```

For maximum throughput in high-volume captures:

<!-- i18n:skip -->

```bash
--gpu-batch-size 4096
```

Larger batches amortize per-batch overhead but add latency (packets wait until the batch fills or a timeout fires). For VoIP monitoring where real-time visibility matters, stay at 256-1024. For bulk PCAP analysis or high-throughput edge capture, use 2048-4096.

### YAML Configuration {#yaml-configuration}

<!-- i18n:skip -->

```yaml
gpu:
  enabled: true
  backend: "auto"
  device_id: 0
  max_batch_size: 1024
  pinned_memory: true
  stream_count: 4
```

## Pattern Matching Algorithms {#pattern-matching-algorithms}

When filtering traffic against large sets of SIP usernames, phone numbers, or other identifiers, the choice of pattern matching algorithm has a dramatic impact on performance.

### Algorithm Options {#algorithm-options}

Set the algorithm with `--pattern-algorithm`:

| Algorithm        | Time Complexity | Best For                                               |
| ---------------- | --------------- | ------------------------------------------------------ |
| `auto` (default) | Adaptive        | General use — selects the optimal algorithm at runtime |
| `linear`         | O(n x m)        | Small pattern sets (fewer than 100 patterns)           |
| `aho-corasick`   | O(n + m + z)    | Large pattern sets (100+ patterns)                     |

Where _n_ is input length, _m_ is total pattern length, and _z_ is the number of matches.

In `auto` mode, lippycat switches to Aho-Corasick when the pattern count reaches 100. Below that threshold, linear scan avoids the overhead of building the automaton.

### Performance at Scale {#performance-at-scale}

The difference becomes dramatic as pattern counts grow:

| Pattern Count | Linear Scan | Aho-Corasick | Speedup |
| ------------- | ----------- | ------------ | ------- |
| 10            | 1.2 us      | 0.8 us       | 1.5x    |
| 100           | 12 us       | 0.9 us       | 13x     |
| 1,000         | 120 us      | 1.0 us       | 120x    |
| 10,000        | 1.2 ms      | 1.1 us       | ~1,100x |
| 100,000       | 12 ms       | 1.3 us       | ~9,200x |

Aho-Corasick match time remains nearly constant regardless of pattern count because all patterns are compiled into a finite automaton that processes each input byte exactly once.

### Configuration {#configuration}

Use automatic selection for most deployments:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 --pattern-algorithm auto
```

Force Aho-Corasick for large filter lists:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor central:55555 \
  --pattern-algorithm aho-corasick \
  --pattern-buffer-mb 128
```

Use a linear scan for a handful of patterns:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 --pattern-algorithm linear
```

In YAML:

<!-- i18n:skip -->

```yaml
voip:
  pattern_algorithm: "auto"
  pattern_buffer_mb: 64
```

Memory usage for Aho-Corasick is modest: 100,000 patterns averaging 20 characters each consume under 100 MB for the full automaton. For lawful interception workloads with tens of thousands of targets ([Chapter 17](lawful-interception.md)), Aho-Corasick is the only viable choice.

## BPF Filters {#bpf-filters}

BPF (Berkeley Packet Filter) filters run in kernel space, discarding unwanted packets before they reach lippycat. This is the most efficient form of filtering because rejected packets never cross the kernel-userspace boundary.

Capture only SIP traffic:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 -f "port 5060"
```

Capture SIP and an RTP port range:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor central:55555 \
  -i eth0 -f "port 5060 or portrange 10000-20000"
```

Capture traffic for a specific host:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 -f "host 192.168.1.100 and port 5060"
```

In VoIP deployments, explicit SIP and RTP port constraints are the safest way to reduce userspace load without dropping SIP-over-TCP:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor central:55555 \
  -i eth0 --sip-port 5060 --rtp-port-range 10000-20000
```

See [Appendix C: BPF Filter Reference](../appendices/bpf-reference.md) for the full filter syntax.

## Distributed Scaling {#distributed-scaling}

Distributed deployments ([Chapter 6](../part3-distributed/architecture.md)) introduce additional tuning dimensions: batch parameters control gRPC efficiency, VoIP filtering at the edge reduces bandwidth, and hierarchical topologies spread load across tiers.

### Hunter Batch Parameters {#hunter-batch-parameters}

Hunters batch packets before sending them to the processor over gRPC. Tune `--batch-size` and `--batch-timeout` based on the latency-throughput trade-off you need:

For low-latency monitoring with few calls:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor central:55555 \
  --batch-size 16 --batch-timeout 50
```

For the balanced production default:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor central:55555 \
  --batch-size 64 --batch-timeout 100
```

For high-throughput bulk capture:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor central:55555 \
  --batch-size 256 --batch-timeout 500
```

Larger batches reduce gRPC overhead per packet but increase the maximum time a packet waits before transmission (the batch timeout, in milliseconds).

### Edge Filtering {#edge-filtering}

One of the biggest performance wins in distributed mode is filtering at the edge. When hunters use VoIP-specific subcommands and GPU-accelerated filtering, they can reduce the volume of traffic forwarded to the processor by over 90%:

Create the edge filter:

<!-- i18n:skip -->

```bash
lc set filter -P central:55555 --tls-ca ca.crt \
  --type sip_user --pattern alicent
```

Start the hunter with edge filtering and GPU acceleration:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor central:55555 \
  --sip-port 5060 \
  --rtp-port-range 10000-20000
```

The processor pushes the `alicent` SIP-user filter to the hunter. The hunter buffers calls at the edge and forwards only matching calls, so the processor receives a fraction of the raw traffic.

### Processor Capacity {#processor-capacity}

Processors track their internal load (PCAP write queue depth, upstream backlog) and signal flow control to hunters when overloaded:

| Queue Utilization   | Flow Control Signal | Hunter Behavior   |
| ------------------- | ------------------- | ----------------- |
| < 30%               | CONTINUE            | Normal sending    |
| 30-70%              | SLOW                | Reduce batch rate |
| 70-90%              | PAUSE               | Stop sending      |
| < 30% (after PAUSE) | RESUME              | Resume sending    |

See [Hunter Flow Control](../part3-distributed/hunt.md#flow-control) for persistent SLOW pacing and `--slow-interval-ms`.

If you see SLOW or PAUSE signals in processor logs ([Chapter 12](../part4-administration/operations.md)), the processor is becoming a bottleneck. Options:

1. Add more processors and split hunters across them.
2. Enable edge filtering to reduce inbound volume.
3. Use hierarchical mode: regional processors aggregate from local hunters, then forward to a central processor.

### Hierarchical Topologies {#hierarchical-topologies}

For large-scale deployments (50+ hunters), a two-tier hierarchy avoids overloading a single processor:

<!-- i18n:skip -->

```
50 hunters --> 5 regional processors --> 1 central processor
```

Each regional processor handles 10 hunters and applies protocol analysis before forwarding summaries upstream. This reduces the central processor's load by an order of magnitude. See [Chapter 6](../part3-distributed/architecture.md) for topology configuration.

## Environment-Specific Tuning {#environment-specific-tuning}

Different deployment environments call for different combinations of the techniques above. Here are tested configurations for common scenarios.

### Embedded Systems (Raspberry Pi, ARM SBCs) {#embedded-systems-raspberry-pi-arm-sbcs}

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 \
  --tcp-performance-mode memory \
  --memory-optimization
```

Expect 10-50 concurrent calls. The `memory` profile keeps TCP buffers conservative. Enable `--memory-optimization` to aggressively reclaim buffers.

### Virtual Machines {#virtual-machines}

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 \
  --tcp-performance-mode balanced \
  --max-tcp-buffers 5000
```

Adjust TCP buffer limits based on the RAM allocated to the VM.

### Bare Metal Servers {#bare-metal-servers}

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 \
  --tcp-performance-mode throughput \
  --max-tcp-buffers 20000
```

On dedicated hardware with 8+ GB RAM and a modern CPU, use the `throughput` profile. If you have an NVIDIA GPU and have built with `-tags cuda`, add `--gpu-backend auto` to let CUDA or SIMD selection pick the best backend. For 10GbE+ interfaces, distribute capture across additional hunters.

### Kubernetes / Containers {#kubernetes--containers}

<!-- i18n:skip -->

```yaml
# Pod resource limits
resources:
  limits:
    memory: "4Gi"
    cpu: "4"
  requests:
    memory: "2Gi"
    cpu: "2"
```

<!-- i18n:skip -->

```bash
lc sniff voip -i eth0 \
  --tcp-performance-mode balanced \
  --max-tcp-buffers 5000
```

Match the TCP profile to the container's memory limit — the `balanced` profile's 100 MB fits comfortably within a 2 GB container. GPU passthrough to containers is possible but complex.

### Distributed Hunter on Constrained Edge {#distributed-hunter-on-constrained-edge}

For hunters deployed on small edge devices that forward to a central processor:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor central:55555 \
  --batch-size 32 --batch-timeout 200 \
  --sip-port 5060 --rtp-port-range 10000-20000 \
  --tls-ca ca.crt
```

SIP/RTP port constraints reduce capture load without dropping TCP SIP. Small batch sizes keep memory usage predictable. If you are using a CUDA build, add `--enable-voip-filter --gpu-backend cpu-simd` for accelerated edge matching without GPU hardware.

## Memory Profiling {#memory-profiling}

When tuning, it helps to observe actual memory usage. Enable pprof for Go's built-in memory profiler:

<!-- i18n:skip -->

```bash
sudo lc tap voip -i eth0 --debug-listen 127.0.0.1:6060
```

In another terminal, capture a heap profile:

<!-- i18n:skip -->

```bash
go tool pprof http://localhost:6060/debug/pprof/heap
```

The `--debug-listen` flag is available on `tap`, `process`, and `hunt`, and
accepts loopback addresses by default. To expose pprof on a non-loopback
address, add `--debug-allow-non-loopback`. Existing deployments can keep using
`LC_PPROF_ADDR=127.0.0.1:6060` when the flag is omitted.

For quick checks without pprof:

Watch memory usage over time:

<!-- i18n:skip -->

```bash
watch -n 10 'ps -o rss,vsz,comm -p $(pgrep -f "lc (sniff|hunt|process|tap)")'
```

If memory grows continuously, check for:

- TCP stream timeout too high (stale buffers not released)
- Buffer count too high for available RAM
- Missing `--memory-optimization` flag on constrained systems

## Quick Reference {#quick-reference}

| Goal                      | What to Tune                                                                                                   |
| ------------------------- | -------------------------------------------------------------------------------------------------------------- |
| Reduce memory usage       | `--tcp-performance-mode minimal`, `--memory-optimization`, `--max-tcp-buffers`                                 |
| Increase throughput       | `--tcp-performance-mode throughput` for `sniff voip`, `--tcp-performance-mode high_performance` for `tap voip` |
| Reduce latency            | `--tcp-performance-mode latency` for `sniff voip`, `--tcp-performance-mode low_latency` for `tap voip`         |
| Scale across segments     | Distribute hunters, filter at edge, hierarchical processors                                                    |
| Handle large filter lists | `--pattern-algorithm aho-corasick`, `--pattern-buffer-mb 128`                                                  |
| Capture at 10GbE+         | scale out with additional hunters                                                                              |
