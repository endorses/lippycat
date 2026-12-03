# Standalone Mode with `lc tap` {#standalone-mode-with-lc-tap}

Tap mode combines local packet capture with full processor capabilities in a single process. It's the right choice when you want per-call PCAP, TUI serving, command hooks, or upstream forwarding — but don't need the complexity of separate hunter and processor nodes.

**The formula**: `tap = process + hunt - gRPC`

As shown in {{#figure fig-tap-architecture}}, tap combines everything `hunt` can do (capture, GPU filtering, protocol detection) and everything `process` can do (PCAP writing, TUI serving, command hooks, virtual interface) — without the gRPC transport between them.

<!-- i18n:skip -->

<figure id="fig-tap-architecture">

<!-- i18n:skip -->

```mermaid
flowchart LR
    subgraph Tap["lc tap (single process)"]
        direction LR
        C[Capture<br>+ Filtering] --> A[Protocol<br>Analysis]
        A --> W[(PCAP Writing)]
        A --> V[Virtual<br>Interface]
    end

    NIC["Network<br>Interface"] --> C
    TUI[TUI Client] <-->|gRPC| Tap
    A -.->|optional| UP[Upstream<br>Processor]
```

<figcaption>Capture and analysis within a standalone tap.</figcaption>

<!-- i18n:skip -->

</figure>

## When to Use Tap {#when-to-use-tap}

| Scenario                               | Use                      | Why                                   |
| -------------------------------------- | ------------------------ | ------------------------------------- |
| Quick packet inspection                | `lc sniff`               | Simplest, CLI output only             |
| VoIP monitoring on one machine         | `lc tap voip`            | Per-call PCAP, TUI, no infrastructure |
| Capture + TUI on one machine           | `lc tap`                 | Full processor features locally       |
| Edge node with local + central capture | `lc tap --processor`     | Standalone + upstream forwarding      |
| Multi-segment distributed capture      | `lc hunt` + `lc process` | Multiple capture points required      |

The key question: **do you need to capture from multiple machines?** If yes, use hunt + process. If no, tap is simpler.

## Upstream Forwarding Modes and Local Evidence {#upstream-forwarding-modes-and-local-evidence}

When `--processor` is set, `--forward-mode packets` is the compatibility
default. It sends raw packets so the upstream can create PCAPs, serve packet
views, inject a virtual interface, and perform canonical analysis.

`--forward-mode events` instead performs canonical analysis at the tap and
sends only normalized metadata. Raw packet bytes and file content never enter
the event transport. Packet-dependent upstream features are therefore
unavailable, but the tap's local PCAP writers, rotation, per-call output, and
post-write hooks continue to work:

<!-- i18n:skip -->

```bash
sudo lc tap --no-filter-policy allow -i eth0 -P central:55555 --forward-mode events \
  --auto-rotate-pcap --auto-rotate-pcap-dir /var/lib/lippycat/pcap \
  --event-spool-dir /var/lib/lippycat/event-spool \
  --event-destination-id central-events --event-trusted-cert central.crt \
  --tls-cert node.crt --tls-key node.key --tls-ca ca.crt
```

Use this topology to retain forensic evidence at the edge while centralizing less revealing metadata. Reliable event delivery uses a recoverable spool; `memory-only` can lose queue-admitted events on processor crash. Protect PCAP and event spools with restricted permissions, encryption and retention limits. Bound event modes reject packet fallback. Only unbound `memory-only` compatibility mode may explicitly permit fallback. Default packet mode remains interoperable with packet-only upstream versions.

Configure the authenticated immediate receiver before enabling reliable events. See [Event receiver binding](../part4-administration/operations.md#event-receiver-binding) for mTLS, custody scope, immutable storage identity and migration, and the [configuration reference](../appendices/config-reference.md#event-receiver-binding-settings) for flags, YAML and environment variables.

### Operating the reliable upstream event spool {#operating-the-reliable-upstream-event-spool}

With `event_stream_registration_version` set to `1`, each ordinary event stream presents the generation issued at registration. The sender waits for confirmation before offering a retained batch. When a registration is replaced, an old stream or a delayed `Open` can return `ABORTED`. The sender retries under a fresh registration. With version `0`, an updated receiver binds the stream to the registration current when `Open` arrives. A delayed legacy request can therefore bind to a replacement with the same peer and profile.

Event producers and processor relays negotiate `loss_report_version: 1` during registration. This enables `ReportEventLosses` to carry an immutable original loss-only batch while `PAUSE` blocks ordinary event sending, even with earlier payload retained. Its receipt acknowledges only that report: it advances no ordinary batch/event frontier or cumulative ACK and removes no sender spool record. The original carrier remains pending and is sent unchanged in ordinary order after `RESUME`; only an ordinary cumulative ACK retires it. Reports do not release data admission or reset its `SLOW` timer. Peers selecting version `0` retain ordered loss delivery and provide no independent loss progress through `PAUSE`.

Give each tap its own spool directory and monitor both its configured limit and
filesystem free space. Encoded record payloads are limited to 4 MiB even when
total spool storage is unlimited; if an event or its exact loss report cannot
be stored, forwarding stops instead of hiding the loss. For recovery behavior
and the safe response to startup or durability errors, see
[Event spool storage and recovery](../part4-administration/operations.md#event-spool-storage-and-recovery).

## Capture Selection and Snaplen {#capture-selection-and-snaplen}

Tap also defaults to `--no-filter-policy deny`. For intentional broad capture without applicable managed filters, use `--no-filter-policy allow` or YAML `tap.no_filter_policy: allow`. Active selectors and explicit protocol/BPF restrictions still apply. Disabled filters and rules targeted to another exact source ID cannot grant selection; conflicting duplicate IDs and unsupported active selectors are rejected.

GPU flags are available in CUDA builds. In all builds, generic and VoIP tap commands also accept `tap.voip_filter.enabled`, `tap.voip_filter.gpu_backend` and `tap.voip_filter.gpu_batch_size` in the configuration file; `cpu-simd` works without CUDA. Other protocol subcommands reject explicit `tap.voip_filter` settings. Backend names must be `auto`, `cuda`, `opencl` or `cpu-simd`; invalid names and malformed settings fail before debug listeners, stores or capture start. Valid but unavailable backends retain CPU fallback. Live interface names are checked early; device availability remains a capture activation check.

Tap combines applicable remote BPF rules with OR and intersects that result with local capture restrictions. An IP-only application policy may add an IP capture hint as a further restriction. Mixed policies containing SIP, RADIUS or other application selectors omit that IP hint so traffic selected by those rules remains visible. Capture hints never bypass explicit BPF restrictions or grant application selection authority.

Tap preflights live BPF policy changes with each configured device’s IPv4 netmask and local name resolution before changing stored policy or draining the old producer. This opens no receiving handles and rejects reported netmask or name-resolution failures. Live-only BPF extensions remain deferred to actual installation; this indeterminate result can also hide a malformed suffix. Custom capture providers and configurations without device names retain context-dependent deferral; startup still requires capture sources. Unknown actual link types use a provisional catalog, and successful preflight does not guarantee later source installation or atomic rollback.

Tap prepares the complete replacement application policy before draining the old producer, then publishes that same prepared candidate once at the application boundary. Preparation failure preserves the active matchers and selection lifetimes. If publication succeeds but source continuation or cleanup fails, tap retains the published application and target policy and blocks packet admission until owner reconciliation. Retrying the same policy preserves those selection lifetimes. Managed filter storage can already have committed before application preparation fails; complete capture, producer and durable-store rollback remains unavailable.

Tap publishes its complete local filter policy, including an explicitly empty policy, before capture in ordinary mode or with shared-policy `startup: local`. Shared `startup: wait` cannot initialize selection from a provisional empty store; `wait` and `cached` require a verified snapshot. Merely configuring `--no-filter-policy allow` grants no initial authority. Only an initialized empty policy permits intentional broad capture with `allow`; an unavailable or invalid initial policy remains blocked. Active selectors for another protocol are not treated as an empty policy.

Tap reports successful startup after every configured local source has activated. The virtual hunter shows `WARNING` while capture is inactive or waiting for policy. It shows `HEALTHY` when the current capture generation is active and policy allows processing.

Before a capture policy change, tap finishes accepted TCP parser work under the old policy and waits for accepted packet injections to cross the local processor boundary. Partial messages cannot be completed with bytes received under the new policy. Existing call lifetimes survive equivalent policy renewal; learned media selections are revalidated against the active policy. Stopping the source cancels and joins its TCP parser even if the surrounding runtime remains active.

When a packet matches both a learned media rule and ordinary application filters, tap rechecks the filters that matched at capture before passing the packet to the processor. Removing and re-adding a filter does not restore its match on queued packets. If the learned candidate list overflows, an uninterrupted independent match can still release the original packet without call attribution.

In native tap, a reassembled TCP SIP message keeps the direct filters that matched it and the call that supplied any inherited filters. While the message waits, a replacement filter or a later call with the same Call-ID cannot select it. A direct filter that remains active can still release the message after the call expires.

When a call times out or is evicted, tap stops assigning newly captured RTP to that call while its PCAP finishes writing. A new call can receive media on the reused endpoint when it is the only eligible owner. Calls completed by SIP BYE retain their trailing-media grace period.

Native `tap voip` uses `voip.call_expiration_time` for inactive call associations in live capture and file replay. Set a positive Go duration such as `90s`. `LIPPYCAT_VOIP_CALL_EXPIRATION_TIME` overrides the selected YAML value, which can also be written as `hunter.voip.call_expiration_time`. On omission, the native tap uses `30m`. This deadline is independent of the completion grace period and the per-call PCAP writer timeout.

With the `conn` log stream enabled, tap records selected RTP as UDP flows. The connection summary includes the captured endpoint addresses and ports, packet counts and IP byte counts in each direction. When the endpoint is reused after the flow idle timeout, the new flow gets a separate UID.

Reopening live tap capture clears DNS tunneling evidence and RADIUS request associations from the retired handles. Queued records from those handles cannot seed the replacement state. Records from the new handles can correlate even when their timestamps repeat or move backward. Reapplying an unchanged filter keeps the existing handles and their evidence.

`--snaplen` sets captured bytes per packet for hunt and tap (default: `262144`; accepted range: `1..1048576`). Hunter configuration uses `hunter.capture.snaplen` or `LIPPYCAT_HUNTER_CAPTURE_SNAPLEN`; tap uses `tap.capture.snaplen` or `LIPPYCAT_TAP_CAPTURE_SNAPLEN`. Explicit flags override the documented environment variable, YAML, then the default. CLI, environment and quoted YAML counts require decimal digits without signs or whitespace; native YAML values must be integers. Zero, fractions, units and overflow are rejected. Startup reports requested and effective snaplen for each source. Unsupported requests or backend clamping fail startup and close the capture generation.

Programmatic capture options retain `0` as omission, preserving the backend or file-header default. Shared sniff/watch live capture keeps its existing `65535` default when no snaplen is requested. PCAP output headers accommodate the format's unsigned 32-bit record capacity; writers preserve packet bytes and captured/original lengths, and reject invalid or unrepresentable records before writing. An explicit writer `Config.Snaplen` remains a smaller enforced output bound; output never silently truncates a record to fit it.

New PCAP files preserve nanosecond capture timestamps. Existing files are not rewritten.

## Ordered File Input {#ordered-file-input}

Repeat `--read-file PATH` to select ordered file input, or set `tap.offline.files` to a YAML list. Each flag argument is a literal path: commas are part of the filename, not separators. A selected list replaces lower-priority lists and preserves duplicates.

`LIPPYCAT_TAP_OFFLINE_FILES` accepts one CSV record; quote paths containing commas. Explicit flags override this environment variable, then YAML. For example, the YAML list `files: ["one.pcap", "segment,2.pcapng.gz", "one.pcap"]` reads the first file twice.

Up to the configured number of file arguments (default `1024`) are read sequentially in the supplied order on each pass, including repeated paths; timestamps do not reorder records. Supported PCAP, PCAPNG and gzip inputs use bounded readers and cancellable backpressure. By default, one unpaced pass runs without live-capture privileges.

When a selected file-replay packet contains a group of original IP fragments, local unified, per-call and rotating PCAP output writes those physical records in input order within the group. Each record keeps its bytes, timestamp, captured length and original length. Selection uses the reconstructed datagram. The original records share a bounded allowance across both IP versions in each pass. A group that cannot be represented in classic PCAP produces an explicit error.

Ordinary VoIP file replay with local media selection uses the checked encapsulation path for SIP call selection and inherited RTP. Independent matches remain eligible on every path. SIP signalling in one IP family can select media in another when the checked path matches.

The SMS keyword filter also keeps multipart assembly, SIP replies and RP acknowledgments within the same checked encapsulation path during ordinary VoIP file replay. Parts of one message can match a keyword across segment boundaries on that path.

With SMS keyword filtering enabled, a multipart match depends on every required part. Before using a queued multipart result, `tap voip` rechecks the contributing selections and the assembly lifetime. Withdrawal of a required part discards any queued packet products that depend on that multipart match. Related SIP responses and RP reports that use a cached keyword decision must pass the same contributor checks within the original assembly lifetime.

With local media selection and both LI and LI handover disabled, `lc tap voip` file replay writes original TCP records to unified and per-call PCAP when an independently selected SIP message is made entirely of complete captured segments that contain exactly that message. This applies to eligible Ethernet records and to raw IP from a single classic PCAP input. Classic PCAP uses one link type per file. The records keep their bytes, link type, timestamps, captured and original lengths in capture order. For unsupported framing, coalesced segments with neighboring message bytes, truncated captures, or inherited-only selection, PCAP contains a synthesized packet carrying only the selected SIP message. Analysis processes one reconstructed SIP message in either case.

Live `lc tap voip` also retains original TCP records in local unified and per-call PCAP when all configured sources support native Ethernet capture with kernel filtering, local media selection is active, and both LI and LI handover are disabled. The direct match must still be valid at handoff, and all complete TCP segments must come from the same capture handle in the current capture policy generation. If exact whole records are unavailable for an accepted SIP message, such as with coalesced segments, truncation, or inherited selection, PCAP writes a synthesized packet containing only the selected SIP message.

During Ethernet file replay, a complete TCP segment can come from IPv4 or IPv6 reassembly. All original records that contribute to a selected SIP message must belong to the same input file, including when a replay lists several files. Unified and per-call PCAP preserve those fragment records and any unfragmented contributors in capture order.

Live Ethernet capture also preserves original IPv4 and IPv6 fragments that contribute complete TCP segments. All records must come from the same capture handle and current capture policy generation. The kernel filter must admit every participating fragment.

Live `tap voip` uses the same local PCAP behavior for selected IPv4 and IPv6 datagrams that it reconstructs from fragments. All live interfaces share one allowance for retaining fragments. A group can reach PCAP output only when the capture reader observed all its members on the same handle under the same policy generation and that generation is still current at handoff. A policy change can discard an incomplete or queued group. Kernel capture filters must admit the contributing fragments for reconstruction to complete.

Use `--replay-count N` for exactly `N` complete passes over the selected file list, including the first pass. The default is `1`; file input is required. Counts must be integers from `1` to `4294967295`. CLI and environment values use unsigned decimal digits without whitespace or units; YAML requires an integer or the same decimal string. Configuration uses `tap.offline.repeat_count` or `LIPPYCAT_TAP_OFFLINE_REPEAT_COUNT`; explicit flags override environment, YAML and the default.

Before another pass starts, accepted packets and native protocol output settle through the selected local or receiver custody boundary. Inputs are revalidated, capture analysis and replay clocks start fresh, and configured pacing restarts from the new pass. Cumulative counters, current filters and authorization deadlines remain run-owned: repetition neither renews authority nor rewrites original timestamps. A source failure drains the accepted prefix and ends the run; a settlement failure prevents the next pass. Only the final pass publishes final completion status.

Tap keeps the same local processor, source, filters and output sinks across passes. Native parser and call lifetimes are recreated; displayed SIP Call-ID values stay unchanged while per-call outputs distinguish the separate lifetimes. All offline tap input remains unavailable with upstream forwarding.

LI supports repeated tap file input. Each pass has separate SIP/RTP media state. The first pass performs normal SIP logical call correlation; later passes only reuse retained decisions for the original Call-ID. A missing or expired decision uses a deterministic standalone Call-ID hash without creating correlation records, learning new evidence or extending correlation deadlines.

Accepted LI output and deferred callbacks settle before the next pass starts. Task authorization, revocation, destination checks and original delivery deadlines remain in force. RADIUS requests and their uniquely associated replies share a CIN within a pass; a new capture epoch identifies a separate exchange without extending its original request lifetime. Repetition does not reactivate tasks or renew logical call evidence.

For repeated local tap file input, central call retry, BYE/grace, SMS and correlation expiry follow the consumed pass high-water, including excluded progress carried by the next selected record and EOF. Pausing replay does not age this protocol state; displayed physical timestamps and real-time authorization remain separate. These clock guarantees do not cover single-pass mixed-live or remote hunter analysis. Configured output idle limits and completed-call tombstone retention still use run time.

PCAPNG inputs may mix section byte orders and interface link types, timestamp resolutions and offsets. Section-local interface IDs and original packet times remain distinct. Within one input operation or pass, concurrently open readers share the configured active-interface limit (default `4096`); each section also stays within that limit. IPv4/IPv6 fragment owners stay isolated by section and interface while sharing the existing reassembly limits. Gzip inputs have the same bounds.

Add `--replay-pace` for cancellable timestamp pacing; it defaults to `false` and requires file input. The first selected record with an original timestamp establishes the pacing baseline. Later waits follow nonnegative effective high-water gaps across files, including filtered intervals; backward and timestamp-less records keep the existing effective timeline. Downstream waits add wall delay without catch-up bursts. Pacing changes scheduling only, preserving capture timestamps, analysis clocks and authorization expiry.

Pacing configuration uses `tap.offline.pace` or `LIPPYCAT_TAP_OFFLINE_PACE`. Explicit flags override the environment variable, then YAML and the default. Values must be strict booleans; explicit `false` overrides an enabled lower-priority setting.

The `tap.offline` configuration subtree and `LIPPYCAT_TAP_OFFLINE_*` environment namespace support files, pacing, finite repeat counts and the six reader limits below. Other options, including timestamp ordering, fail before runtime setup even when their value is zero, false, null or empty. Repeating `--read-file` adds another file argument; it does not enable an unlimited replay loop.

Reader limits use `tap.offline.max_packet_bytes`, `tap.offline.max_record_bytes`, `tap.offline.max_reader_bytes`, `tap.offline.max_temp_bytes`, `tap.offline.max_files` and `tap.offline.max_interfaces`. Corresponding environment variables use `LIPPYCAT_TAP_OFFLINE_MAX_*`, such as `LIPPYCAT_TAP_OFFLINE_MAX_PACKET_BYTES`. Explicit flags override environment, YAML and defaults. All limits must be positive integers; CLI, environment and string values require unsigned decimal digits without whitespace or units, while native YAML integers are accepted. Explicit limits require file input even at their default values. Invalid, overflowing or incompatible limits fail before runtime side effects.

| Setting | Flag | Default | Description |
| --- | --- | --- | --- |
| `tap.offline.max_packet_bytes` | `--replay-max-packet-bytes` | `1048576` (1 MiB) | Captured packet bytes per record. |
| `tap.offline.max_record_bytes` | `--replay-max-record-bytes` | `16777216` (16 MiB) | Decoded record bytes, including framing and metadata. |
| `tap.offline.max_reader_bytes` | `--replay-max-reader-bytes` | `67108864` (64 MiB) | Aggregate reader buffering and reserved workspace bytes. |
| `tap.offline.max_temp_bytes` | `--replay-max-temp-bytes` | `1073741824` (1 GiB) | Task-owned temporary storage bytes; streaming does not force spooling. |
| `tap.offline.max_files` | `--replay-max-files` | `1024` | Sequential file arguments; duplicate paths count separately. |
| `tap.offline.max_interfaces` | `--replay-max-interfaces` | `4096` | Aggregate active interface descriptors across open readers. |

Reader limits are shared across one native input operation or pass, independently of capture queues, fragment retention and protocol analysis budgets. Validation requires `max_packet_bytes + 16 <= max_record_bytes <= max_reader_bytes` and enough reader space for the checked workspace. Before reading, the reader conservatively reserves two maximum records, two maximum packets, gzip/bufio and option buffers, and exact interface tables. Metadata-heavy PCAPNG can exhaust the aggregate reader limit before allocation; a later limit failure preserves and drains the accepted prefix.

Native source-order streaming, including gzip input, currently creates no temporary files; `max_temp_bytes` does not enable or force spooling. Shared indexed storage retains its stricter existing memory ledger and rejects a storage disk allowance above this temporary limit before work begins; the reader limit does not create an independent subledger.

Hunt/tap file input now defaults to `1024` sequential arguments instead of `64`, and a `1 MiB` captured-packet limit instead of the legacy shared reader’s `16 MiB` limit. The separate cap of `64` sources for legacy concurrent merge readers is unchanged; it is not the file-argument cap for these native commands. Explicitly adjust validated limits if existing captures need larger packets.

For source-order file analysis, timestamp-less PCAPNG records use the effective high-water time seen so far in the pass, or zero before any earlier observation. That initial synthetic zero also participates in the high-water timeline. Backward timestamps do not lower that analysis clock. Original capture metadata retains the missing timestamp and its explicit provenance marker; this synthesis does not invent an original observation time.

Reliable file hunters independently negotiate exact file provenance with every relay and the receiving processor. Original packet-view support alone is insufficient; older peers refuse readiness while retained custody stays intact. File argument, section, interface and record identity, original lengths, exact timestamps and explicit missing-time markers travel with the represented bytes. Authenticated source sessions own separate replay clocks and joined parser, call and output lifetimes across reconnects; they share existing aggregate resource limits. File observations remain historical and cannot renew authorization or shared logical LI evidence. An authenticated source retirement request, rather than a transport disconnect, ends the receiver’s file lifetime; the receiver signs completion after accepted output joins. Local tap keeps the equivalent native path without a loopback transport; its existing external-upstream restriction remains.

Compatible remote monitors negotiate the file profile and retain physical file facts alongside the displayed analysis time. Replayed file progress cannot expire live monitoring state. Classic-PCAP exports preserve representable physical originals and truncation lengths; missing physical timestamps, representative derived products and dates outside that format’s range fail explicitly instead of becoming apparently original packets. Packet-view recipes preserve the physical bytes while selecting the decoded analysis view. Legacy packets keep their existing interpretation.

Hunter and tap application filtering and edge DNS tunneling analysis own their retention clocks for the capture lifetime. Live capture uses monotonic current time; file input advances a capture-time high-water clock in processing order, including prior filtered records and the final valid observation at EOF. Backward timestamps cannot revive expired evidence, and replay starts no wall-clock cleanup worker for these owners. Reconnect retains capture state. Original packet timestamps and authorization expiry remain separate. Other protocol retention owners and processor enrichment are governed by their own policies.

During live tap capture, DNS, TLS, HTTP, mail and VoIP use the local source’s elapsed time to expire incomplete messages and other retained protocol state. A hardware clock jump on another flow cannot discard a locally captured partial SMTP message. During file replay, each pass uses recorded time. In both modes, packets keep their original capture timestamps.

ESP-NULL capture remembers a confirmed inner protocol for five minutes and IPv6 fragment continuation context for 30 seconds. At either deadline a continuation needs fresh evidence to decode. Live capture measures elapsed time within the capture generation. File replay ages these entries only when the capture timeline advances. Both kinds of context share 4,096 entries across the live interfaces or files in one pass. Live capture logs when the limit is reached and declines new context while the table is full. File replay stops at the record that would exceed the limit.

For locally captured TCP, UDP, ICMPv4 and ICMPv6, connection summaries and flow UIDs use the source’s elapsed time for idle expiry. A hardware timestamp jump on another flow cannot split the connection or rotate its UID. Summary timestamps and durations still come from the captured packets. Transported packets and file replay use their own timelines.

For local live DNS events, elapsed time controls how long a query can match a response and when a tunneling notice can repeat. Event timestamps and DNS round-trip times come from packet capture timestamps. Transported traffic and replay advance their own clocks. A live hunter event spool with DNS correlation or tunneling notices enabled must drain data from the earlier analysis policy before starting a new session.

During file replay, an accepted DNS query starts its response window at the furthest capture time the pass has reached. The same clock governs how long a reused transaction ID remains ambiguous. An ambiguous response has no measured RTT. A uniquely matched response uses the original query and response timestamps to calculate RTT.

In live hunter and tap event analysis, the local capture clock controls how long a DHCP or NTP request can match a reply and when the same host or service can appear in inventory again. A reply timestamped before its request cannot establish a match. At the configured deadline the association expires. Events retain the physical capture times. Packets received from another node and packets read from a file advance separate clocks.

File input suppresses omitted live interface, snaplen and promiscuous-mode defaults. Explicit live settings conflict with files, including `--interface any`, an explicit snaplen or promiscuous value, and `--pcap-buffer-size`, even at their defaults. Live eBPF admission cannot be combined with file input.

Tap file input supports local processing and output. EOF joins protocol finalizers and local processing before exit; a later corrupt record preserves the accepted prefix and returns an error. File input with `--processor` or configured upstream processors is currently rejected because legacy upstream delivery cannot preserve replay provenance.

```bash
lc tap --read-file one.pcap --read-file "segment,2.pcapng.gz" \
  --no-filter-policy allow --write-file combined.pcap --insecure
```

`--insecure` in this local example disables TLS on the tap management listener; it is not required for reading files.

## Retained capture input bytes {#retained-capture-input-bytes}

Hunter and tap each have a shared capture input budget of `67108864` bytes by default. Set it with `--capture-payload-bytes`, the role’s environment variable (`LIPPYCAT_HUNTER_CAPTURE_PAYLOAD_BYTES` or `LIPPYCAT_TAP_CAPTURE_PAYLOAD_BYTES`), or YAML (`hunter.capture_payload_bytes` or `tap.capture_payload_bytes`), in that order of precedence. Enter a positive unsigned 64-bit decimal byte count. Invalid values stop startup before capture or storage opens. In the typed hunter and tap configuration, zero selects the default. A standalone shared packet buffer keeps its legacy unbounded behavior when the byte limit is omitted.

Regular input may occupy at most `floor(3 × total / 4)` bytes, while SIP-priority input may use the whole shared pool. A SIP packet routed or demoted to the regular lane uses the regular share. Each reserved input keeps one byte reservation while waiting for a lane, through its input lane and the merger’s pending handoff; entering the merged output releases that input reservation. Oversized input cannot be admitted. Existing packet-slot capacities still apply. Buffer snapshots report actual input usage and limits in bytes separately from packet-slot occupancy. Before byte admission, a blocked caller still owns its current record outside the pool. This budget does not bound backend read buffers, unadmitted caller records, merged output, downstream collectors, reassembly state, kernel buffers or total process memory.

Tap uses a separate local-source queue payload limit of `67108864` bytes by default. Set `tap.forwarding_payload_bytes` or `LIPPYCAT_TAP_FORWARDING_PAYLOAD_BYTES` to a positive unsigned decimal byte count; environment overrides YAML, and explicit zero or malformed values fail before startup effects. One source-lifetime allowance covers capture, detection workers, current and published batches, and synchronous processor handoff. Shared packet storage is counted once. Live capture refuses admission at capacity; finite capture flushes partial batches and waits for consumers. If pinned raw and derived packet storage cannot fit together, finite capture returns a resource error while preserving earlier selected packets. Parser retention, downstream processor output queues, encoding scratch and total process memory are separate scopes. There is no dedicated CLI flag.

Before generic local analyzer metadata is encoded for forwarding, its encoded bytes, detached summary and Details strings, and logical descriptors reserve the same forwarding byte allowance. The encoded span then counts as shared backing; the remaining metadata allowance stays charged through the last consumer. Replacing metadata must fit both representations until the replacement succeeds. Configured byte pressure can therefore refuse a packet whose raw bytes alone would fit. Finite tap flushes partial batches and waits for consumers; when pinned raw data and metadata cannot coexist, it returns a resource error while preserving earlier selected packets. Input-dependent SMS retains metadata under the existing shared SIP retention owner; its encoded queue payload still counts in the forwarding pool. This is a logical active-retention bound; unrelated parser state, transport serialization/encryption scratch and process RSS remain separate.

For selected TCP SIP originals, the forwarding byte budget covers every retained physical TCP segment or IP fragment and the reconstructed SIP view. Shared backing bytes count once across pending products. File replay fails promptly if one selected product cannot fit alongside its current input record.

When ordinary `tap voip` retains complete TCP SIP originals for PCAP, the structured connection summary uses verified unfragmented records and verified IPv4 or IPv6 Ethernet fragment groups in file replay and on supported native Ethernet interfaces. Its counts, byte totals and timing reflect each contributing packet. Live contributors must remain within their original capture activation and current selection publication. The reconstructed SIP message still supplies call selection and call metadata.

Live `tap voip` can count verified IPv4 and IPv6 fragments in a local `conn` stream even with PCAP output disabled. This applies to ordinary capture with `matched` signalling, `local` media, and LI and LI handover disabled. The reassembled UDP datagram must pass ordinary selection directly, and the contributing fragments must come from the same capture handle and current capture policy. The summary records physical packet and IP byte totals, UDP payload bytes, and available capture timing. If a group retained only for connection accounting becomes unavailable, the tap uses its usual logical datagram accounting.

In version 2, `packet_queues.holdings_available` distinguishes measured no active owners from unavailable or older reports. Typed rows show held packet references and batch holdings in producer staging (partial batches and sealed batches awaiting admission or retirement), dequeued sending, reliable replay, receipt verification and native processing. Registry epochs identify role aggregates across current, candidate and retiring owners; owner counts and capacities come from the actual contributing instances. Missing capacities are unavailable, while explicit zero is measured zero. Copies may overlap within and between roles; these counts are neither unique original-packet counts nor byte totals. The shared forwarding reservation remains the unique backing, replay-credit and metadata allowance observation. These samples do not affect selection, custody or flow control.

Tap packet and batch settings accept strict decimal integers: `tap.buffer_size`, `tap.batch_size` and `tap.batch_timeout_ms` must be positive; `tap.sip_buffer_size: 0` retains automatic matching to the regular capacity. Their exact environment variables are `LIPPYCAT_TAP_BUFFER_SIZE`, `LIPPYCAT_TAP_BATCH_SIZE`, `LIPPYCAT_TAP_BATCH_TIMEOUT_MS` and `LIPPYCAT_TAP_SIP_BUFFER_SIZE`. Changed CLI flags override environment, then YAML and defaults. Malformed types, negative counts, duration overflow and unrepresentable allocations fail before capture, debug listeners or processor storage. The shared `pcap_buffer_size` key and `LIPPYCAT_PCAP_BUFFER_SIZE` keep the nonpositive default sentinel and the positive signed 32-bit backend bound. Typed source embeddings retain zero defaults; checked construction returns invalid resource errors before allocation.

## Basic Usage {#basic-usage}

### Structured protocol logs {#structured-protocol-logs}

Tap shares the processor's structured-log pipeline. Parent flags are inherited
by `tap dns`, `tap http`, and the other protocol subcommands:

<!-- i18n:skip -->

```bash
sudo lc tap dns --no-filter-policy allow -i eth0 --insecure \
  --log-dir /var/log/lippycat --log-streams conn,dns
```

Logging is disabled by default. When forwarding upstream, the default
`--log-emit-stage terminal` emits only at the terminal processor. See
[Structured Protocol Logs](../part5-advanced/structured-protocol-logs.md) for field schemas,
TSV/JSONL behavior, rotation, lower-bound observations, and privacy controls.

TLS is enabled by default for the management interface (TUI connections):

Standalone capture with TLS:

<!-- i18n:skip -->

```bash
sudo lc tap --no-filter-policy allow -i eth0 --tls-cert server.crt --tls-key server.key
```

For local testing without TLS:

<!-- i18n:skip -->

```bash
sudo lc tap --no-filter-policy allow -i eth0 --insecure
```

Connect the TUI to the tap node:

<!-- i18n:skip -->

```bash
lc watch remote -P tap-host:55555 --tls-ca ca.crt
```

Alternatively, connect without TLS:

<!-- i18n:skip -->

```bash
lc watch remote -P localhost:55555 --insecure
```

`lc watch remote` can connect directly with `--processor` (`-P`) or read target processors and tap nodes from a nodes YAML file. See [Remote TUI Monitoring](../part4-administration/watch-remote.md) for the file format and default search paths.

## Protocol Subcommands {#protocol-subcommands}

Like `sniff` and `hunt`, `tap` has protocol-specific subcommands.

### VoIP (`tap voip`) {#voip-tap-voip}

The most common tap mode. Per-call PCAP is enabled by default:

VoIP capture with SIP user filtering:

<!-- i18n:skip -->

```bash
sudo lc tap voip --no-filter-policy allow -i eth0 --sip-user alicent --insecure
```

`--sip-user` supplies a local SIP user/phone restriction for completed UDP and reassembled TCP messages. It checks `From`, `To` and `P-Asserted-Identity`, supports comma-separated wildcard patterns, and uses the existing phone-number normalization. A matching call can retain local eligibility only within its scoped call lifetime; unrelated or ambiguous media cannot borrow it. Managed selection and authorization still apply. `--no-filter-policy allow` permits standalone selection when no managed filters exist; a local user does not override the default `deny` policy. `--signalling-policy all` also remains subject to this local restriction.

For live `tap voip`, `--tcp-sip-idle-timeout` controls reader inactivity after the TCP SIP reader receives data. The flag overrides `LIPPYCAT_VOIP_TCP_SIP_IDLE_TIMEOUT`, then YAML `voip.tcp_sip_idle_timeout`. Use an explicit unit such as `2s`, or zero for the 120-second default. File replay uses its capture clock. `--tcp-max-streams` overrides `LIPPYCAT_VOIP_MAX_STREAMS`, then YAML `voip.max_streams`. Supply an unsigned decimal count. Both directions share one connection slot, and zero means unlimited.

In ordinary `tap voip`, an active `conn` log can count whole original TCP segments that contribute to an eligible selected SIP message even when no PCAP output is configured. The connection row uses original packet counts, IP and TCP payload bytes, and capture times.

VoIP capture with TLS and a per-call PCAP directory:

<!-- i18n:skip -->

```bash
sudo lc tap voip --no-filter-policy allow -i eth0 \
  --per-call-pcap-dir /var/voip/calls \
  --tls-cert server.crt --tls-key server.key
```

VoIP capture narrowed to a SIP port:

<!-- i18n:skip -->

```bash
sudo lc tap voip --no-filter-policy allow -i eth0 --sip-port 5060 --insecure
```

Tap VoIP resolves `--udp-only`, `--sip-port`, and `--rtp-port-range` before opening debug listeners or capture. Explicit flags override `LIPPYCAT_TAP_VOIP_UDP_ONLY`, `LIPPYCAT_TAP_VOIP_SIP_PORTS`, and `LIPPYCAT_TAP_VOIP_RTP_PORT_RANGES`, respectively, then the matching `tap.voip` YAML settings. Use `true` or `false` for UDP-only mode and quoted comma-separated ports or ranges in YAML. Empty port or range strings clear lower-priority values. Regular capture and eBPF admission use the same validated settings.

Selective media capture on Linux:

<!-- i18n:skip -->

```bash
sudo lc tap voip --no-filter-policy allow -i eth0 --sip-user alicent \
  --rtp-ebpf --sip-port 5060 --insecure
```

With `--rtp-ebpf`, RTP/RTCP endpoints are learned from matched calls' SDP;
`--rtp-port-range` is unnecessary. `--sip-port` is optional and narrows signaling
capture. Media is captured only after selection and endpoint publication, so
earlier RTP is not buffered. An explicitly configured RTP range still restricts
learned endpoints. See [selective media capture with eBPF](../part5-advanced/voip.md#selective-media-capture-with-ebpf).

VoIP RTP admission settings under `hunter.voip.rtp_ebpf` and `tap.voip.rtp_ebpf` are checked before debug listeners, stores or kernel setup, even when admission is disabled. Booleans accept only true/false; counts require positive integers or unsigned decimal text, and `shadow_sample_every` must fit uint32. Durations accept positive duration strings or integer nanoseconds. Nulls, fractional counts, overflow and invalid mode/policy names fail. Changed flags override the corresponding lower-priority leaf, including explicit false. Startup uses the checked, detached candidate. Existing defaults, enabled-session representation limits and interface-domain rules remain unchanged; mode or policy alone never enables admission.

High-performance VoIP capture:

<!-- i18n:skip -->

```bash
sudo lc tap voip --no-filter-policy allow -i eth0 --tcp-performance-mode high_performance --insecure
```

Per-call PCAP creates separate SIP and RTP files for each call:

<!-- i18n:skip -->

```
20250123_143022_abc123_sip.pcap    # SIP signaling
20250123_143022_abc123_rtp.pcap    # RTP media
```

VoIP command hooks work the same as on the processor:

<!-- i18n:skip -->

```bash
sudo lc tap voip --no-filter-policy allow -i eth0 \
  --voip-command '/opt/scripts/process-call.sh %callid% %dirname%' \
  --insecure
```

### DNS (`tap dns`) {#dns-tap-dns}

DNS capture with tunneling detection and alerting:

Dedicated `tap dns` selects validated UDP messages and reconstructed split or coalesced TCP messages, delivering each selected original once in capture order without changing its bytes, lengths, timestamps or source identity. Every message owner sharing an original must remain selected; alternatives are grouped per owner and flat inherited IDs include only IDs common to every owner. Captured management-rule lifetimes are rechecked at admission and final sealing. Native TCP framing requires an observed SYN; midstream data needs independently captured IP or explicit no-filter authority.

In `tap dns`, local `--domain` and `--domains-file` patterns form one family of alternatives. Every completed owner must match at least one local pattern as well as management selection; IP or no-filter authority cannot bypass this requirement for midstream, opaque or unresolved data. Local matches use only validated wire question names, answer owner names and CNAME targets, never names inferred by query correlation. Without local patterns, independent IP and explicit no-filter selection retain their usual behavior. Unavailable UDP source identity disables query correlation but does not prevent validated wire-domain selection; ordinary capture supplies source identity.

Native `tap dns` retention shares `events.reassembly.max_retained_bytes` (default 64 MiB) across originals, provenance, framing, correlation and selection proofs, with the existing 100,000-session bound. Query correlation retains its existing pending-query and byte sublimits inside that total. Expiry uses the resolved DNS query-correlation age. Reusable bounded namespace workspace is precharged; totals below the native reservation minimum fail before startup. Replay expiry follows capture-time high-water progress and EOF, and each replay pass starts with fresh native DNS state after pending work drains.

DNS settings use explicit flags, then `LIPPYCAT_TAP_DNS_PORTS`, `LIPPYCAT_TAP_DNS_UDP_ONLY`, `LIPPYCAT_TAP_DNS_DOMAIN_PATTERN` and `LIPPYCAT_TAP_DNS_DOMAINS_FILE`, then YAML `tap.dns.ports`, `tap.dns.udp_only`, `tap.dns.domain_pattern` and `tap.dns.domains_file`. Ports default to `53` and require a string of distinct comma-separated decimal ports from 1 through 65535, including in YAML; explicitly empty ports are invalid. UDP-only defaults to false and requires a boolean. An explicit false or empty local selector overrides lower-priority values for that setting only. A selected nonempty domains-file path must provide at least one valid pattern; it is loaded once before debug or runtime startup into an immutable snapshot.

Explicit canonical DNS analysis ports must agree with the dedicated capture ports: use `--dns-analysis-ports`, `LIPPYCAT_EVENTS_DNS_PORTS` or YAML `events.dns.ports` as a nonempty list of decimal port strings, such as `["53", "5353"]` in YAML. The legacy tunneling switch uses `--detect-tunneling`, `LIPPYCAT_DNS_DETECT_TUNNELING` or `dns.detect_tunneling` (default true). Explicit canonical `--dns-notices`, `LIPPYCAT_EVENTS_DNS_NOTICES` or `events.dns.notices` takes precedence over that legacy enablement; canonical false suppresses notices even when the legacy switch is true. Within each setting, explicit flags override its environment variable, then YAML, then the default.

The native source enriches each completed DNS message once before positive selection. Canonical notices are emitted only by processor analysis, avoiding duplicate source notices. Missing, conflicting or malformed bytes cannot establish domain matches; normal nonmatches and final policy rejection remain distinct from analysis failure and packet loss. These guarantees apply to dedicated DNS capture.

With `tap.packet_dedup.enabled` set to false, its default, a selected complete TCP DNS message can reach structured DNS logs and canonical notice analysis even when its original also contains an unselected message. PCAP still requires every message sharing the original to pass selection. Finite replay processes earlier admitted raw batches before committing the completed DNS event to the shared notice timeline. With packet deduplication enabled, DNS analysis follows the originals admitted by the deduplicated path.

Native DNS packet tunneling evidence is separated by validated capture source and checked VLAN/tunnel path. Producer, session, capture epoch, file and interface facts keep same-domain query counts and scores independent across sources. Repeated messages from one physical source accumulate evidence; changing selection rules does not create a new source. A native message without validated source context supplies stateless entropy without retained tunneling evidence. All sources share the existing detector limits. Enrichment scores grant no packet-selection authority; canonical event notices retain their separate detector.

DNS capture with tunneling alerts:

<!-- i18n:skip -->

```bash
sudo lc tap dns --no-filter-policy allow -i eth0 \
  --tunneling-command 'echo "ALERT: %domain% score=%score%" >> /var/log/tunneling.log' \
  --tunneling-threshold 0.7 \
  --insecure
```

DNS capture with custom ports:

<!-- i18n:skip -->

```bash
sudo lc tap dns --no-filter-policy allow -i eth0 --dns-port 53,5353 --udp-only --insecure
```

### HTTP (`tap http`) {#http-tap-http}

HTTP packet-mode reader queues, pipe pumps, comparison ranges and chunk descriptors share the existing HTTP byte allowance across directions and capture sources. Reservations precede copying or allocation and remain until the last reader or pump reference ends, including after an integrity failure. A metadata-only refusal stops the affected generation without evicting another source. Copied reader payload is charged once; configured defaults and limits are unchanged.

Dedicated `tap http` reconstructs complete split and coalesced TCP messages and delivers each selected original once in capture order, preserving bytes, lengths, timestamps and source identity. Every message sharing an original must satisfy local content filters and current management selection. Remote alternatives remain grouped per message; flat inherited IDs contain only IDs common to every owner. Independent IP or explicit no-filter selection may forward unavailable HTTP payload only without local content filters. Captured predicate lifetimes are checked again at admission and final sealing.

Native HTTP field selection requires complete physical capture records. An independent raw packet match can still retain a short record when no local content filter must match.

With a local HTTP content selector, configured event forwarding or structured logs, and packet deduplication disabled, a complete selected request can produce an event even when its original contains another request that PCAP selection rejects. The event keeps the capture time of its final byte. Accepted raw responses still supply response fields and file observations. Structured logs join requests and responses with the same connection identity. Dedup-enabled capture and analysis started only by a remote subscriber use the accepted raw packet path.

Local HTTP filter categories are conjunctive; patterns within a category are alternatives. Body keyword matching requires `--capture-body` and examines only the bounded body preview (default 65536 bytes); URL, query-string and User-Agent keyword matches remain available without body capture. Selection waits for complete framing, including chunks and trailers. EOF drains pending work; each replay pass recreates native framing state, and live policy boundaries join the old parser before admitting a fresh generation.

Tap HTTP settings use explicit flags, then matching `LIPPYCAT_TAP_HTTP_*` environment variables, then `tap.http.*` YAML values, then defaults. Text keys are `ports`, `host_pattern`, `path_pattern`, `methods`, `status_codes`, `user_agent_pattern`, `content_type_pattern`, `hosts_file`, `paths_file`, `user_agents_file`, `content_types_file` and `keywords_file`; environment suffixes are the uppercase keys. Ports require a string of distinct decimal ports from 1 through 65535, including in YAML (default `80,8080,8000,3000,8888`); explicitly empty ports are invalid. Empty selectors disable only that source. Selected pattern files must contain at least one valid pattern and are loaded once before debug or runtime startup.

Resource keys are `buffer_bytes`, `max_sessions`, `max_header_bytes`, `capture_body` (boolean) and `max_body_size`, with the same uppercase environment suffixes. `--http-buffer-bytes` defaults to 67108864 shared logical bytes for originals, framing, provenance, parser workspace and proofs; `--buffer-size` also limits retained packet count. `--http-max-sessions` defaults to 1000 and `--http-max-header-bytes` to 1048576. Native page and context reservations are charged before admission; configurations below the required reservation minimum fail before startup. The same typed snapshot supplies canonical HTTP analysis ports and its body-preview profile; header and preview sizes must fit the existing 1 MiB representability limits. These logical limits are not Go heap or RSS bounds.

HTTP capture with host filtering:

<!-- i18n:skip -->

```bash
sudo lc tap http --no-filter-policy allow -i eth0 --host "*.example.com" --insecure
```

HTTPS content selection and TLS key delivery are unavailable in `tap http` and `hunt http`. Nonempty `--tls-keylog` or `--tls-keylog-pipe` settings are rejected before startup. Local sniff and watch decryption are separate features.

### TLS (`tap tls`) {#tls-tap-tls}

TLS handshake capture with JA3/JA3S/JA4 fingerprinting:

Dedicated `tap tls` reconstructs split and coalesced hellos and delivers each selected original once in capture order, preserving its bytes, lengths, timestamps and source identity. Every message sharing an original must remain selected, including shared TLS record headers and an unresolved successor. Captured management-rule alternatives are grouped per message; flat inherited IDs contain only IDs common to every owner. Current authority is checked at admission and final sealing. Native framing requires an observed SYN; midstream data needs independent IP or explicit no-filter authority.

With a local SNI selector, configured event forwarding or structured logs, and packet deduplication disabled, a complete selected ClientHello can produce an event even when its TCP original also contains an unselected hello. PCAP still needs selection for every message in that original. The event uses the TLS record’s physical completion time and counts its observed ClientHello and ECH offer once. Positive SNI selection uses the captured outer name. Dedup-enabled and unfiltered TLS capture use accepted originals for canonical TLS analysis.

Local `--sni` and `--sni-file` patterns form one family of alternatives: every completed message owner must match at least one configured pattern, in addition to management selection. IP or no-filter authority cannot bypass this local requirement, including for midstream, opaque or unresolved data. Management rules can also select JA3, JA3S and JA4; no local fingerprint flags are added. With no local SNI patterns, independent IP and explicit no-filter selection retain their usual behavior.

Native TLS packet retention shares `events.reassembly.max_retained_bytes` (default 64 MiB) across original bytes, provenance, ownership graphs, selection proofs, reassembly pages and parser state. It uses the existing 100,000-session and five-minute idle bounds, with a combined 1 MiB application-retention limit per connection across both directions. The aggregate byte allowance is shared, not a separate allowance for each namespace or connection. It includes reusable bounded namespace workspace; totals below the native reservation minimum are rejected before startup. No new resource defaults are introduced.

TLS settings use explicit flags, then `LIPPYCAT_TAP_TLS_PORTS`, `LIPPYCAT_TAP_TLS_SNI_PATTERN` and `LIPPYCAT_TAP_TLS_SNI_FILE`, then YAML `tap.tls.ports`, `tap.tls.sni_pattern` and `tap.tls.sni_file`. Ports default to `443` and require a string of distinct comma-separated decimal values from 1 through 65535, including in YAML; explicitly empty ports are invalid. An empty local selector disables only that source. A selected nonempty SNI-file path must provide at least one valid pattern. The file is loaded once before debug or runtime startup and retained as an immutable configuration snapshot; global TLS settings are unchanged.

At EOF, native TLS retires unresolved framing without inventing hello fields. Offline replay drains pending native work at each pass boundary and starts fresh TLS state for the next pass. These original-contribution guarantees apply to dedicated TLS capture.

Structured TLS logs and normalized events use the configured TLS ports. The analysis can reconstruct a complete hello from selected originals even when its TLS record header spans TCP segments. The event uses the capture time of the record that completes the hello.

TLS capture with SNI filtering:

<!-- i18n:skip -->

```bash
sudo lc tap tls --no-filter-policy allow -i eth0 --sni "*.example.com" --insecure
```

### Email (`tap email`) {#email-tap-email}

Native plaintext SMTP, POP3 and IMAP packet capture shares one bounded mail store and worker budget. The default protocol is `all`; plaintext ports default to SMTP `25,587`, IMAP `143` and POP3 `110`. Implicit TLS ports `465`, `993` and `995` are rejected. Successful SMTP STARTTLS, POP3 STLS or IMAP STARTTLS ends plaintext interpretation; ciphertext cannot satisfy content filters.

With `tap email --protocol=smtp`, a local content selector, configured event forwarding or structured logs, and packet deduplication disabled, a selected complete DATA transfer can produce an SMTP event even when its accepted `354` reply shares a TCP original with unselected control traffic. The event uses the terminating byte’s capture time and the accepted SMTP sender and recipients. The usual MIME limits and file metadata policy apply. Packet deduplication and a separately configured log body preview that requires different capture limits use the accepted raw packet path.

Mail reassembly page capacity and saved source-context backing consume the same session and aggregate byte allowances as native readers or retained originals. The allowance is shared across SMTP, POP3 and IMAP, both directions and all sessions of one owner. Page storage is reserved before copying; a saved context is charged once while any page retains it, and bytes return after consumption, integrity refusal or joined shutdown. Reassembly page-count limits still apply. The byte limit can therefore refuse queued or read-ahead data even when captured-original bytes alone would fit; raw PCAP output and independent selection keep their existing rules. These are logical active-retention bounds, not Go heap or RSS measurements.

Native mail reconstruction keeps immutable capture-source facts and the separately checked VLAN/tunnel path in its session, assembler and failed-generation keys. Identical TCP tuples on different paths cannot supply each other’s SMTP DATA bytes, POP3 terminators or IMAP tagged approvals. Same-path traffic retains normal completion and selection. Session and failed-generation identity storage remains charged to the existing shared mail limits.

Local address, sender, recipient, subject and keyword filters use completed message facts. Configured filter groups are conjunctive; patterns within a group are alternatives. IMAP `--mailbox` and `--command` require `imap` or `all`; supported message commands are `FETCH` (including `UID FETCH`) and `APPEND`, not POP3 commands. A selected IMAP message needs an unambiguous supported literal and its captured tagged `OK`; mailbox context requires a captured successful `SELECT` or `EXAMINE`. Incomplete, conflicting or unavailable fields cannot satisfy a positive selector.

Selected output preserves each whole original's bytes, lengths, timestamps and capture order. Configured local positive filters must hold for every message sharing an original. Original-local IP or explicit no-filter permission remains an alternative to completed management field matches; neither bypasses configured local selectors. Completed management field selection needs a captured, still-current selecting alternative for every contributing message. Pending original bytes, ownership and selection proofs stay charged until publication or discard. EOF joins pending work; each replay pass and capture-policy rearm starts fresh native mail state, so another file or lifetime cannot complete an earlier prefix. Replay expiry follows capture-time high-water progress.

An admitted short capture with a checked outer IP layer and an unavailable TCP view can still retain its exact original through independent IP selection or an explicitly allowed empty policy. This requires no mandatory local content selector. The record carries no mail fields and does not enter a mail stream.

Canonical structured email events and file analysis remain SMTP-only. Explicit SMTP capture ports also establish canonical analysis roles on custom ports, and completed SMTP events apply the same local selectors. Native POP3/IMAP packet selection does not add POP3/IMAP structured event streams.

SMTP-only email capture:

<!-- i18n:skip -->

```bash
sudo lc tap email --no-filter-policy allow -i eth0 --protocol smtp --insecure
```

Email capture with sender filtering:

<!-- i18n:skip -->

```bash
sudo lc tap email --no-filter-policy allow -i eth0 --sender "*@suspicious.com" --insecure
```

Body capture is opt-in for every native mail protocol; keywords never enable it implicitly and can only inspect retained preview content. The default preview limit is `65536` bytes (64 KiB); `0` selects that default. `tap.email.capture_body` requires a boolean and `tap.email.max_body_size` accepts decimal integers from `0` through `2147483647`. SMTP and `all` additionally require a preview limit no larger than `1048576` bytes (1 MiB), within the existing shared canonical application-retention envelope. Pure POP3/IMAP modes have no additional canonical 1 MiB setting restriction; their existing native content, session and aggregate bounds still apply. A preview limit is not a reservation or a process-memory limit.

The SMTP preview setting also reaches canonical SMTP and file analysis independently of `files.max_size`. Explicit `--capture-body=false` disables the separate log preview opt-in; omitting the email body setting preserves that log option. POP3/IMAP previews support native selection without adding canonical email events or file extraction for those protocols.

Email settings resolve explicit flags, then exact `LIPPYCAT_TAP_EMAIL_*` environment variables, then `tap.email.*` YAML values, then defaults. The selected values and pattern files become an immutable snapshot before debug or runtime startup; global `email.*` settings are unchanged. Ports must be nonempty strings of distinct decimal values from 1 through 65535, with no overlap between protocols; port settings for inactive protocols are rejected. Empty local selectors clear only their own source. Selected pattern files must contain at least one valid pattern. See the [tap email configuration reference](../appendices/config-reference.md#tap-email-configuration) for every exact key and environment variable.

Routine email startup diagnostics summarize content filters without logging sender, recipient, subject, mailbox, command or keyword selector text. Deliberately requested protocol stdout/JSON and structured `smtp.log` metadata retain their documented fields.

### RADIUS (`tap radius`) {#radius-tap-radius}

Native hunter and tap RADIUS association keeps supplied capture-source facts and the checked VLAN/tunnel path separate from displayed source labels. Identical endpoint tuples and identifiers from different files, capture epochs, interfaces or paths cannot inherit request attribution. Explicit incomplete or contradictory native context permits direct message matching without request/response inheritance. All sources share the existing transaction and byte limits; these local namespaces add no capture-origin authority.

RADIUS mode combines local authentication/accounting capture with processor
outputs such as PCAP, structured logs, and remote TUI display:

<!-- i18n:skip -->

```bash
sudo lc tap radius --no-filter-policy allow -i mirror0 --radius-port 1645,1646 \
  --log-dir /var/log/lippycat --log-streams radius --insecure
```

For hunt and tap, explicit local BPF restrictions and remote BPF policy also constrain RADIUS capture; the RADIUS service-port predicate does not bypass either restriction. Include both request and response directions and every service port needed for transaction correlation in those restrictions. A BPF match controls capture admission and never establishes subscriber identity or grants application selection.

Exact account, MAC, attribute, and scoped line criteria use the same flags as
`sniff radius` and `hunt radius`. Ordinary RADIUS capture does not require an LI
build; optional authorized X2 delivery is configured independently. See
[RADIUS capture and POI](../part5-advanced/radius.md) for the complete setup.

## PCAP Writing {#pcap-writing}

Tap supports all three PCAP modes from the processor (see [Chapter 8](process.md) for details):

Unified PCAP:

<!-- i18n:skip -->

```bash
sudo lc tap --no-filter-policy allow -i eth0 --write-file /var/capture/all.pcap --insecure
```

Per-call PCAP, which is enabled by default for `tap voip`:

<!-- i18n:skip -->

```bash
sudo lc tap voip --no-filter-policy allow -i eth0 \
  --per-call-pcap --per-call-pcap-dir /var/capture/calls --insecure
```

Auto-rotating PCAP:

<!-- i18n:skip -->

```bash
sudo lc tap --no-filter-policy allow -i eth0 \
  --auto-rotate-pcap --auto-rotate-pcap-dir /var/capture/bursts \
  --auto-rotate-idle-timeout 30s --auto-rotate-max-size 100M --insecure
```

Command hooks (`--pcap-command`, `--voip-command`) work identically to the processor.

## TUI Serving {#tui-serving}

Tap nodes serve a management gRPC API on `--listen` (default: `:55555`), allowing TUI clients to connect for real-time monitoring:

Start the tap with TLS:

<!-- i18n:skip -->

```bash
sudo lc tap voip --no-filter-policy allow -i eth0 --tls-cert server.crt --tls-key server.key
```

Connect the TUI from another terminal:

<!-- i18n:skip -->

```bash
lc watch remote -P tap-host:55555 --tls-ca ca.crt
```

For local development, use `--insecure` on both tap and TUI:

<!-- i18n:skip -->

```bash
sudo lc tap voip --no-filter-policy allow -i eth0 --insecure
```

<!-- i18n:skip -->

```bash
lc watch remote -P localhost:55555 --insecure
```

## Upstream Forwarding {#upstream-forwarding}

Tap nodes can forward captured traffic to a central processor, acting as edge nodes in a hierarchical deployment ({{#figure fig-tap-upstream-forwarding}}):

An edge tap captures locally and forwards to the central processor:

<!-- i18n:skip -->

```bash
sudo lc tap voip --no-filter-policy allow -i eth0 \
  --processor central-processor:55555 \
  --tls-cert edge.crt --tls-key edge.key --tls-ca ca.crt
```

This gives you the best of both worlds: local PCAP writing and TUI access at the edge, plus central aggregation.

### Capture Buffer Telemetry {#capture-buffer-telemetry}

Tap uses regular, SIP-priority, and merged-output lanes. With
`sip_buffer_size: 0`, the SIP capacity automatically matches `buffer_size`; a
positive value is an explicit override.

`sip_priority_classified` counts every packet recognized and routed through the
SIP-priority path, including packets later demoted or finally dropped.
`capture_buffer_sip_demotions` counts classified packets retained by the regular
lane after the SIP lane filled and is not packet loss.
`capture_buffer_sip_drops` counts classified packets rejected by both input
lanes and is final packet loss. Use the three lane length/capacity pairs to
locate the saturated stage.

<!-- i18n:skip -->

<figure id="fig-tap-upstream-forwarding">

<!-- i18n:skip -->

```mermaid
flowchart LR
    subgraph Edge["Edge Tap Node"]
        T[Local Capture]
        LP[(Local PCAP)]
        T --> LP
    end

    subgraph Central["Central Processor"]
        P[Aggregation]
        CP[(Central PCAP)]
        P --> CP
    end

    T -->|gRPC/TLS| P
    TUI1[Local TUI] <-->|gRPC| T
    TUI2[Central TUI] <-->|gRPC| P
```

<figcaption>Tap forwarding with local and central monitoring.</figcaption>

<!-- i18n:skip -->

</figure>

## Virtual Interface {#virtual-interface}

Expose filtered traffic to third-party tools via a virtual network interface:

Capture and expose traffic on a virtual interface:

<!-- i18n:skip -->

```bash
sudo lc tap voip --no-filter-policy allow -i eth0 --virtual-interface --insecure
```

Monitor with Wireshark:

<!-- i18n:skip -->

```bash
wireshark -i lc0
```

Alternatively, run tcpdump:

<!-- i18n:skip -->

```bash
tcpdump -i lc0 -w filtered.pcap
```

Requires `CAP_NET_ADMIN` capability. See `--vif-name`, `--vif-type`, `--vif-buffer-size` for configuration.

## Configuration File {#configuration-file}

All tap flags can be set in `~/.config/lippycat/config.yaml`:

<!-- i18n:skip -->

```yaml
tap:
  interfaces:
    - eth0
  bpf_filter: ""
  buffer_size: 10000
  sip_buffer_size: 0 # Automatic: match buffer_size
  batch_size: 100
  batch_timeout_ms: 100
  listen_addr: ":55555"
  id: "edge-tap-01"
  processor_addr: "" # Empty for standalone, set for upstream forwarding

  per_call_pcap:
    enabled: true
    output_dir: "/var/capture/calls"
    file_pattern: "{timestamp}_{callid}.pcap"

  auto_rotate_pcap:
    enabled: false
    output_dir: "/var/capture/bursts"
    idle_timeout: "30s"
    max_size: "100M"

  pcap_command: "gzip %pcap%"
  voip_command: ""
  command_timeout: "30s"
  command_concurrency: 10

  tls:
    cert_file: "/etc/lippycat/certs/server.crt"
    key_file: "/etc/lippycat/certs/server.key"

  voip:
    sip_user: ""
    udp_only: false
    sip_ports: ""
    tcp_performance_mode: "balanced"
    tcp_reassembly_shards: 1
```

### Upstream Failover {#upstream-failover}

Use `--processors upstream-a:55555,upstream-b:55555` for ordered external alternatives with one sticky active connection. See [Failover and Reliable Delivery](processor-failover.md#failover-and-reliable-delivery) for shared selection settings, authenticated raw relay admission, signed policy, central receipts and operational limits. Tap local outputs continue during upstream outages; independent receivers keep separate analysis state.
