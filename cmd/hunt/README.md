# Hunt Command - Hunter Node Operation

The `hunt` command runs lippycat as a hunter node - a lightweight edge capture agent that forwards packets to a central processor node.

## Overview

Hunters capture packets at the network edge and forward matched packets to processor nodes via gRPC. This distributed architecture allows:

- Scalable packet capture across multiple network segments
- Edge filtering to reduce bandwidth
- Centralized analysis and monitoring
- Network segmentation (capture in restricted zones, analyze elsewhere)

Live capture with a BPF restriction requires a named Linux Ethernet or loopback interface that can install the complete policy in the kernel before receiving packets. Unsupported combinations return a startup or policy update error. [Live capture filtering](../../docs/manual/src/part3-distributed/processor-failover.md).

## Basic Usage

```bash
# Standard hunter mode (waits for applicable processor filters)
lc hunt --processor processor.example.com:55555 --interface eth0

# Multiple interfaces (waits for applicable processor filters)
lc hunt --processor 192.168.1.100:55555 -i eth0,eth1

# With custom hunter ID (waits for applicable processor filters)
lc hunt --processor processor:55555 --id edge-01

# VoIP hunter with call buffering (waits for applicable processor filters)
lc hunt voip --processor processor:55555
```

## Capture Selection and Snaplen

Capture selection defaults to `deny` for every hunter protocol and for the shared application-filter library. With no enabled filter applicable to this exact hunter ID, no packets are selected. Intentional broad capture requires `--no-filter-policy allow`, `LIPPYCAT_HUNTER_NO_FILTER_POLICY=allow`, or YAML `hunter.no_filter_policy: allow`; explicit flags override environment, YAML, then the default. Only exact lowercase `allow` and `deny` are accepted. This setting does not override active selectors, protocol/BPF restrictions or transport exclusions.

Replacement application matchers are constructed separately from live CPU and GPU state. A failed preparation leaves the active selectors and their existing selection lifetimes intact. Publication checks that the prepared policy still matches its original baseline and consumes it once. This preparation does not provide complete rollback if a later capture installation or producer transition fails.

When an initialized live hunter policy change requires capture replacement, the old capture sources are closed and joined before the new application and manager policy is published. Replacement receiving handles open afterward. A later source, producer or cleanup failure retains the published policy and blocks packet admission; the running hunter terminates safely rather than continuing under the previous authority. Owner reconciliation of the same policy preserves its published selection lifetimes. This does not provide complete rollback across capture, producers and durable storage, or cover initial ordinary startup as one transaction.

Signed policy acceptance commits the desired revision durably before installation. An installation failure can therefore leave a committed revision unavailable for capture even before application publication. The same valid signed revision may retry installation without extending its authorization deadline. An LI-owned hunter restart still requires a fresh authority revision. Expiry, authority withdrawal and storage faults still block capture; a successful durable commit is not an installation receipt.

Filter targets use exact hunter IDs; disabled filters and rules targeted elsewhere do not contribute to selection or active counts. Conflicting duplicate IDs are rejected before definition publication. Advertised filter types reflect implemented capture matchers: HTTP selectors require the concrete HTTP stream path; `CALL_ID` and `CODEC` are omitted, and an unsupported selector in active applicable policy is rejected. A BPF-only policy restricts capture but does not grant application-level selection. Direct IP matches retain their filter IDs alongside other matches.

`--snaplen` sets captured bytes per packet for hunt and tap (default: `262144`; accepted range: `1..1048576`). Hunter configuration uses `hunter.capture.snaplen` or `LIPPYCAT_HUNTER_CAPTURE_SNAPLEN`; tap uses `tap.capture.snaplen` or `LIPPYCAT_TAP_CAPTURE_SNAPLEN`. Explicit flags override the documented environment variable, YAML, then the default. CLI, environment and quoted YAML counts require decimal digits without signs or whitespace; native YAML values must be integers. Zero, fractions, units and overflow are rejected. Startup reports requested and effective snaplen for each source. Unsupported requests or backend clamping fail startup and close the capture generation.

Programmatic capture options retain `0` as omission, preserving the backend or file-header default. Shared sniff/watch live capture keeps its existing `65535` default when no snaplen is requested. PCAP output headers accommodate the format's unsigned 32-bit record capacity; writers preserve packet bytes and captured/original lengths, and reject invalid or unrepresentable records before writing. An explicit writer `Config.Snaplen` remains a smaller enforced output bound; output never silently truncates a record to fit it.

New PCAP files preserve nanosecond capture timestamps. Existing files are not rewritten.

## Ordered File Input

Repeat `--read-file PATH` to select ordered file input, or set `hunter.offline.files` to a YAML list. Each flag argument is a literal path: commas are part of the filename, not separators. A selected list replaces lower-priority lists and preserves duplicates.

`LIPPYCAT_HUNTER_OFFLINE_FILES` accepts one CSV record; quote paths containing commas. Explicit flags override this environment variable, then YAML. For example, the YAML list `files: ["one.pcap", "segment,2.pcapng.gz", "one.pcap"]` reads the first file twice.

Up to the configured number of file arguments (default `1024`) are read sequentially in the supplied order on each pass, including repeated paths; timestamps do not reorder records. Supported PCAP, PCAPNG and gzip inputs use bounded readers and cancellable backpressure. By default, one unpaced pass runs without live-capture privileges.

Use `--replay-count N` for exactly `N` complete passes over the selected file list, including the first pass. The default is `1`; file input is required. Counts must be integers from `1` to `4294967295`. CLI and environment values use unsigned decimal digits without whitespace or units; YAML requires an integer or the same decimal string. Configuration uses `hunter.offline.repeat_count` or `LIPPYCAT_HUNTER_OFFLINE_REPEAT_COUNT`; explicit flags override environment, YAML and the default.

Before another pass starts, accepted packets and native protocol output settle through the selected local or receiver custody boundary. Inputs are revalidated, capture analysis and replay clocks start fresh, and configured pacing restarts from the new pass. Cumulative counters, current filters and authorization deadlines remain run-owned: repetition neither renews authority nor rewrites original timestamps. A source failure drains the accepted prefix and ends the run; a settlement failure prevents the next pass. Only the final pass publishes final completion status.

Each reliable raw hunter pass uses a fresh capture epoch and producer session on the same authenticated registration. Exact file provenance requires sender checkpoint version 3 or later and receiver custody version 2 or later, prepared durably before file data or readiness. Existing legacy records keep their original meaning. Older binaries reject these prepared stores; preserve the complete directories and recover with a compatible binary rather than editing versions or identity files. Existing version-2 epoch-rotation spools remain readable by current binaries.

Add `--replay-pace` for cancellable timestamp pacing; it defaults to `false` and requires file input. The first selected record with an original timestamp establishes the pacing baseline. Later waits follow nonnegative effective high-water gaps across files, including filtered intervals; backward and timestamp-less records keep the existing effective timeline. Downstream waits add wall delay without catch-up bursts. Pacing changes scheduling only, preserving capture timestamps, analysis clocks and authorization expiry.

Pacing configuration uses `hunter.offline.pace` or `LIPPYCAT_HUNTER_OFFLINE_PACE`. Explicit flags override the environment variable, then YAML and the default. Values must be strict booleans; explicit `false` overrides an enabled lower-priority setting.

The `hunter.offline` configuration subtree and `LIPPYCAT_HUNTER_OFFLINE_*` environment namespace support files, pacing, finite repeat counts and the six reader limits below. Other options, including timestamp ordering, fail before runtime setup even when their value is zero, false, null or empty. Repeating `--read-file` adds another file argument; it does not enable an unlimited replay loop.

Reader limits use `hunter.offline.max_packet_bytes`, `hunter.offline.max_record_bytes`, `hunter.offline.max_reader_bytes`, `hunter.offline.max_temp_bytes`, `hunter.offline.max_files` and `hunter.offline.max_interfaces`. Corresponding environment variables use `LIPPYCAT_HUNTER_OFFLINE_MAX_*`, such as `LIPPYCAT_HUNTER_OFFLINE_MAX_PACKET_BYTES`. Explicit flags override environment, YAML and defaults. All limits must be positive integers; CLI, environment and string values require unsigned decimal digits without whitespace or units, while native YAML integers are accepted. Explicit limits require file input even at their default values. Invalid, overflowing or incompatible limits fail before runtime side effects.

| Setting | Flag | Default | Description |
| --- | --- | --- | --- |
| `hunter.offline.max_packet_bytes` | `--replay-max-packet-bytes` | `1048576` (1 MiB) | Captured packet bytes per record. |
| `hunter.offline.max_record_bytes` | `--replay-max-record-bytes` | `16777216` (16 MiB) | Decoded record bytes, including framing and metadata. |
| `hunter.offline.max_reader_bytes` | `--replay-max-reader-bytes` | `67108864` (64 MiB) | Aggregate reader buffering and reserved workspace bytes. |
| `hunter.offline.max_temp_bytes` | `--replay-max-temp-bytes` | `1073741824` (1 GiB) | Task-owned temporary storage bytes; streaming does not force spooling. |
| `hunter.offline.max_files` | `--replay-max-files` | `1024` | Sequential file arguments; duplicate paths count separately. |
| `hunter.offline.max_interfaces` | `--replay-max-interfaces` | `4096` | Aggregate active interface descriptors across open readers. |

Reader limits are shared across one native input operation or pass, independently of capture queues, fragment retention and protocol analysis budgets. Validation requires `max_packet_bytes + 16 <= max_record_bytes <= max_reader_bytes` and enough reader space for the checked workspace. Before reading, the reader conservatively reserves two maximum records, two maximum packets, gzip/bufio and option buffers, and exact interface tables. Metadata-heavy PCAPNG can exhaust the aggregate reader limit before allocation; a later limit failure preserves and drains the accepted prefix.

Classic PCAP requires a nonzero snap length in its file header. PCAPNG uses zero to indicate no per-interface cap. The reader still enforces its configured packet and record limits, and compatible forwarding preserves the original interface value.

Native source-order streaming, including gzip input, currently creates no temporary files; `max_temp_bytes` does not enable or force spooling. Shared indexed storage retains its stricter existing memory ledger and rejects a storage disk allowance above this temporary limit before work begins; the reader limit does not create an independent subledger.

Hunt/tap file input now defaults to `1024` sequential arguments instead of `64`, and a `1 MiB` captured-packet limit instead of the legacy shared reader’s `16 MiB` limit. The separate cap of `64` sources for legacy concurrent merge readers is unchanged; it is not the file-argument cap for these native commands. Explicitly adjust validated limits if existing captures need larger packets.

For source-order file analysis, timestamp-less PCAPNG records use the effective high-water time seen so far in the pass, or zero before any earlier observation. That initial synthetic zero also participates in the high-water timeline. Backward timestamps do not lower that analysis clock. Original capture metadata retains the missing timestamp and its explicit provenance marker; this synthesis does not invent an original observation time.

Reliable file hunters independently negotiate exact file provenance with every relay and the receiving processor. Original packet-view support alone is insufficient; older peers refuse readiness while retained custody stays intact. File argument, section, interface and record identity, original lengths, exact timestamps and explicit missing-time markers travel with the represented bytes. Authenticated source sessions own separate replay clocks and joined parser, call and output lifetimes across reconnects; they share existing aggregate resource limits. File observations remain historical and cannot renew authorization or shared logical LI evidence. An authenticated source retirement request, rather than a transport disconnect, ends the receiver’s file lifetime; the receiver signs completion after accepted output joins. Local tap keeps the equivalent native path without a loopback transport; its existing external-upstream restriction remains.

Ordinary VoIP file replay with local media selection uses the checked encapsulation path for SIP call selection and inherited RTP. Independent matches remain eligible on every path. SIP signalling in one IP family can select media in another when the checked path matches.

The SMS keyword filter also keeps multipart assembly, SIP replies and RP acknowledgments within the same checked encapsulation path during ordinary VoIP file replay. Parts of one message can match a keyword across segment boundaries on that path.

The hunter reads SMS resource limits from `hunter.voip.sms` in YAML or the
`LIPPYCAT_HUNTER_VOIP_SMS_` environment prefix. Use
`lc show config --effective --protocol voip` to see the selected limits and their
sources. [SMS settings and defaults](../../docs/SMS_OVER_IMS.md#configuration-and-resource-limits).

`lc hunt voip --preserve-tcp-originals` sends eligible original Ethernet TCP records in finite best-effort file replay over verified mutual TLS, directly or through compatible packet relays. The flag overrides `LIPPYCAT_HUNTER_VOIP_PRESERVE_TCP_ORIGINALS`, then YAML `hunter.voip.preserve_tcp_originals`. The default is `false`. On each processor receiving from a relay, list the originating hunter ID under the immediate relay ID in `processor.relay_origins`. Every hop must confirm the TCP originals profile before replay starts. The hunter sends original records only for independently selected SIP messages. The terminal processor verifies that the complete records reconstruct one message, analyzes it once and writes the original bytes, lengths and timestamps to unified and per-call PCAP in capture order. Coalesced, truncated or inherited-only messages that still pass selection use synthesized SIP packets. The profile requires local media selection and ordinary packet forwarding, with learned capture, lawful interception and fragment preservation disabled.

Reliable file replay with `--preserve-tcp-originals` supports direct custody and central custody through compatible packet relays. For a relayed route, set `--packet-ack-scope=central`, pin the terminal processor’s receipt certificate, and list the hunter ID under the immediate relay ID in `processor.relay_origins` at each receiving processor. The hunter and terminal prepare their stores for the TCP profile. The hunter confirms the profile and verifies the terminal’s signed readiness before replay, then retains pending records until it verifies their custody receipts. The terminal joins output before signing session retirement. A prepared spool requires the same profile when it reconnects, including when the capture option is omitted. Older binaries cannot reopen a store prepared for this profile.

For finite TCP SIP packet replay, structured connection summaries at the receiving processor use physical packet counts, IP and TCP payload bytes, and capture times from complete original TCP records and verified IPv4 or IPv6 fragment groups. The packet stream still accepts one logical SIP product. Replay observation progress includes any later segment or fragment filling an earlier TCP gap. The message keeps the capture time of its final TCP byte.

Use `lc hunt voip --preserve-fragmented-tcp-originals` for Ethernet file replay or live capture over verified mutual TLS. The flag overrides `LIPPYCAT_HUNTER_VOIP_PRESERVE_FRAGMENTED_TCP_ORIGINALS`, then YAML `hunter.voip.preserve_fragmented_tcp_originals`. The default is `false`. The receiver verifies the original IPv4 or IPv6 fragments behind each reconstructed TCP segment before writing them alongside unfragmented contributors. Both best-effort capture modes support compatible packet relays. Each receiving processor must authorize the original hunter under the immediate relay ID in `processor.relay_origins`. Every hop confirms the matching profile before input begins. Live capture requires supported named Ethernet interfaces with kernel filtering. All contributing fragments must pass the capture filter. This option conflicts with `--preserve-fragment-originals`.

For reliable file replay with `--preserve-fragmented-tcp-originals`, configure the terminal custody destination and pin its receipt certificate. Through compatible packet relays, use `--packet-ack-scope=central` and authorize the originating hunter at every receiving processor. Use a separate spool from any spool already prepared for the version 1 TCP originals profile. The hunter prepares and retains the exact version 2 profile and verifies the terminal’s signed readiness before replay. A reopened version 2 spool still selects its prepared profile when the flag is omitted. The terminal processor can retain both versions and confirms retirement after joining accepted output.

For reliable live capture, pin the receipt certificate of the processor that stores the packets. Through compatible packet relays, use `--packet-ack-scope=central` and authorize the originating hunter at every receiving processor. Use a separate spool from a prepared version 1 TCP originals spool. A reopened version 2 spool selects the prepared profile even when the flag is omitted. The hunter verifies signed version 2 readiness before opening the capture interface. The terminal processor can recover pending groups and retains both versions.

For live capture, `--preserve-tcp-originals` requires supported named Ethernet interfaces and verified mutual TLS. A compatible processor can receive the stream directly or through compatible packet relays. On each processor receiving from a relay, list the hunter ID under the immediate relay ID in `processor.relay_origins`. Every hop confirms the live profile before the hunter activates capture. All contributors must come from the same capture handle and a filter publication that is still current when the hunter sends a best-effort batch or durably stores a reliable batch. The live profile supports memory-only best-effort delivery and reliable packet delivery.

A receiver with structured connection analysis uses complete unfragmented live TCP SIP originals for physical packet counts, IP and TCP payload bytes, and capture times. The packet stream still accepts one logical SIP product. Each connection summary keeps the verified capture epoch and handle.

For reliable live delivery, configure the packet spool and pin the receiving processor’s receipt certificate. With relays, use `--packet-ack-scope=central` and pin the terminal processor’s receipt certificate. The hunter waits for signed readiness before opening capture and preserves each accepted record group until its terminal custody receipt is verified. A prepared spool requires the same live profile when it reconnects, including when the capture option is omitted. Retained groups keep their original capture time and identity after a restart. Legacy disk overflow cannot be used with this profile.

For finite `hunt voip` packet replay, `--preserve-fragment-originals` includes the physical records of a selected native IPv4 or IPv6 reassembly. It defaults to false. The flag overrides `LIPPYCAT_HUNTER_VOIP_PRESERVE_FRAGMENT_ORIGINALS`, then `hunter.voip.preserve_fragment_originals` in YAML. The processor verifies reconstruction, processes one logical datagram and writes the physical records in their arrival order within that datagram. Each destination confirms `fragment_originals_version: 1` over verified mutual TLS.

Groups require independent selection and a reconstructed UDP or TCP view. A group with a current direct match keeps all of its direct IDs. The hunter removes inherited IDs, inherited evidence and associated RTP call annotations from that group. A group selected only by inheritance is refused. The complete gRPC message, including the batch and any relay envelope, must fit the 10 MiB message limit. Event forwarding and monitoring subscriptions reject transport of the original fragment records as a group. Capture filters must admit all contributing IP fragments for reconstruction to complete.

Best-effort file replay supports direct processor connections and compatible packet relays. Each receiving processor authenticates its immediate peer with verified mutual TLS. At each hop that receives from a relay, list the original hunter ID under the immediate relay ID in `processor.relay_origins`. The route must confirm original packet views, exact file provenance and the requested fragment profile before replay starts. [Relay setup](../../docs/manual/src/part3-distributed/processor-failover.md#authenticate-relay-origins).

Each relay binds the pass to the upstream registration that accepted its open. If that registration is lost or replaced, the hunter reports incomplete delivery for the pass. On a deliberate send-side close, the terminal processor finishes analysis and joins configured output for the accepted packets before confirming completion. Best-effort delivery keeps replay state in memory. Durable packet spools and signed custody receipts apply to reliable delivery.

When the route confirms `fragment_view_recipe_version: 1`, replay can apply one verified VXLAN extraction after outer IP reassembly. Selection uses the inner Ethernet packet. The processor checks the recipe against the reconstructed bytes and writes the outer physical records to PCAP. In best-effort replay, a processor with base fragment support handles plain fragment batches. A batch that requires a recipe fails explicitly if the active stream lacks recipe support. Further transformations remain unsupported.

With `--packet-delivery-profile reliable`, the terminal processor needs durable packet custody for the configured destination. Use `--packet-ack-scope central` to replay through relays. Each receiving processor must authenticate the immediate peer over verified mutual TLS. At each hop that receives from a relay, `processor.relay_origins` must explicitly allow the original hunter ID for that relay. Each hop must confirm both fragment versions at registration and stream readiness before the hunter activates the file source. The terminal processor verifies reconstruction before accepting custody. Only its signature acknowledges custody. An incompatible route leaves pending records in the origin spool. [Relay setup](../../docs/manual/src/part3-distributed/processor-failover.md#authenticate-relay-origins).

The sender prepares spool format 5 and the terminal processor prepares custody format 4 before admitting groups. Stored records, including older derived records, retain their original bytes and receipt digests. A prepared spool requires a compatible destination even when the flag is omitted. Preserve the complete store directories for recovery with compatible binaries. Reliable fragment replay is unavailable for learned capture and lawful interception (LI) handover.

Compatible remote monitors negotiate the file profile and retain physical file facts alongside the displayed analysis time. Replayed file progress cannot expire live monitoring state. Classic-PCAP exports preserve representable physical originals and truncation lengths; missing physical timestamps, representative derived products and dates outside that format’s range fail explicitly instead of becoming apparently original packets. Packet-view recipes preserve the physical bytes while selecting the decoded analysis view. Legacy packets keep their existing interpretation.

Hunter and tap application filtering and edge DNS tunneling analysis own their retention clocks for the capture lifetime. Live capture uses monotonic current time; file input advances a capture-time high-water clock in processing order, including prior filtered records and the final valid observation at EOF. Backward timestamps cannot revive expired evidence, and replay starts no wall-clock cleanup worker for these owners. Reconnect retains capture state. Original packet timestamps and authorization expiry remain separate. Other protocol retention owners and processor enrichment are governed by their own policies.

During live capture, native DNS, TLS, HTTP, mail and VoIP processing use the hunter’s elapsed time to age retained state. A delayed packet keeps its capture timestamp. Idle DNS event correlation uses elapsed time between observations even when no new packet arrives. Each file replay pass advances from the timestamps in its input.

During live capture, a completed SMTP message event carries the capture timestamp of the message’s final byte. A hardware timestamp jump on another flow cannot expire the partial message. The configured TCP idle timeout still applies if no more bytes arrive.

For locally captured TCP, UDP, ICMPv4 and ICMPv6, connection summaries and flow UIDs use the source’s elapsed time for idle expiry. A hardware timestamp jump on another flow cannot split the connection or rotate its UID. Summary timestamps and durations still come from the captured packets. Transported packets and file replay use their own timelines.

File input suppresses omitted live interface, snaplen and promiscuous-mode defaults. Explicit live settings conflict with files, including `--interface any`, an explicit snaplen or promiscuous value, and `--pcap-buffer-size`, even at their defaults. Live eBPF admission cannot be combined with file input.

File input keeps the selected delivery profile. Packet hunters default to best effort. Use verified mTLS with a client certificate for the hunter ID and a processor that supports file replay. The hunter keeps pending packets in memory and waits at EOF for the processor to finish accepted output. An uncertain send fails the pass. Reliable packet replay uses sender and receiver stores and waits for custody and loss coverage at the configured receipt scope. The active file capture policy stays fixed for the configured number of passes.

Explicit event mode supports `reliable` and `memory-only` delivery profiles for file input, with packet fallback disabled. EOF joins native protocol analysis and dispatcher sink admission, then waits for receiver acknowledgements of the sealed producer target. Reliable acknowledgements confirm durable receiver custody; memory-only acknowledgements confirm volatile receiver acceptance. A later corrupt record drains the accepted prefix and returns the source error. Cancellation preserves unacknowledged reliable custody. Completion still requires the final status acknowledgement. Original capture times and source identities remain unchanged; EOF does not invent a future analysis timestamp.

An assigned event rejected by the wire encoder, including a Go-zero (`time.Time{}`) timestamp, produces an exact transport loss. The existing event loss report distinguishes that failure from a kind unavailable to the peer and from an assigned event omitted by destination policy. Analysis refusals before an event receives an identity stay in the analysis counter. Each of these observations is separate from packet-drop totals.

After each source EOF, a finite hunter reports `WARNING` while accepted output drains, unless a source or terminal fault requires `ERROR`. Queued originals retain their capture epoch; EOF neither replaces their authority nor renews it. After the final pass’s readers, protocol finalizers and selected delivery profile settle, clean EOF reports `STOPPING`; a source corruption error keeps `ERROR` precedence.

Finite completion publishes a final heartbeat through the active generation’s sole sender and waits for that request’s own acknowledgement before success and transport teardown. An earlier periodic acknowledgement cannot satisfy it. The existing send timeout (5 seconds by default) bounds the entire final-status queue/send/acknowledgement operation, not the preceding capture or custody drain. A stop request starts the configured shutdown budgets; remaining total time also bounds final publication. Failed final publication returns an error, joined with any source error, rather than clean success. The post-custody `raw_packets` snapshot exposes the acknowledged sequence and retained queue in processor status/topology and CLI JSON; an absent legacy snapshot is unavailable, not a measured zero.

Processor status/topology and CLI JSON expose retained reliable-packet state through `raw_packets`; the remote Statistics view shows **Reliable packet custody** per hunter. Treat unavailable legacy values, restored-unknown age and last-known faulted gauges separately from a healthy empty spool. See [retained custody diagnostics](../../docs/manual/src/part3-distributed/processor-failover.md#inspect-retained-custody) for field units and availability.

With the reliable packet stores and mTLS paths already configured:

```bash
lc hunt --processor receiver:55555 --packet-delivery-profile reliable \
  --read-file one.pcap --read-file "segment,2.pcapng.gz" \
  --no-filter-policy allow
```

See [reliable packet setup](../../docs/manual/src/part3-distributed/processor-failover.md#failover-and-reliable-delivery) for store initialization, receipt scope and certificate requirements.

## Processor Failover

Supply `--processors relay-a:55555,relay-b:55555` instead of `--processor`
to configure ordered alternatives. This works with every hunter protocol and
with packet or event forwarding; LI and a common central processor are optional.
The hunter uses one active processor, tries candidates in order at startup, and
tries another when setup or reconnection fails. A working backup stays active
when an earlier candidate recovers; there is no automatic failback.

Each setup attempt is bounded by `--processor-attempt-timeout` (default `10s`).
`--processor-reconnect-attempts` defaults to `1`; `0` skips the extra attempt on
the disconnected destination. Unavailable candidates have separate exponential
backoff with jitter. YAML `hunter.failover.retry_initial` and `retry_max` default
to `1s` and `60s`. Durations must be positive, the initial delay must not exceed
the maximum, and the reconnect count must be nonnegative.

```yaml
hunter:
  processors:
    - address: 192.0.2.10:55555
      tls_server_name: relay-a.example.com
    - relay-b.example.com:55555
  failover:
    attempt_timeout: 10s
    reconnect_attempts: 1
    retry_initial: 1s
    retry_max: 60s
  tls:
    ca_file: /etc/lippycat/ca.crt
```

The hunter selects a processor from explicit CLI flags, then from
`LIPPYCAT_HUNTER_PROCESSOR_ADDR` or `LIPPYCAT_HUNTER_PROCESSORS`, then from the
selected YAML file. At the highest supplied priority, choose either a scalar
address or an ordered list. The environment list accepts comma-separated
addresses. Lists must be nonempty and contain valid, unique `host:port` addresses.
Endpoint objects accept only `address` and optional `tls_server_name`; all
credentials and verification settings are inherited from the existing hunter
TLS configuration. A server-name override requires TLS.

The retry settings read `LIPPYCAT_HUNTER_FAILOVER_ATTEMPT_TIMEOUT`,
`LIPPYCAT_HUNTER_FAILOVER_RECONNECT_ATTEMPTS`,
`LIPPYCAT_HUNTER_FAILOVER_RETRY_INITIAL` and `LIPPYCAT_HUNTER_FAILOVER_RETRY_MAX`
before YAML and defaults. Explicit timeout and reconnect-attempt flags take
precedence. Reconnect attempts use decimal digits and preserve explicit `0`.

Raw packets default to best effort. Optional reliable raw delivery retains immutable
batches until the configured receiver or common central destination signs durable
acceptance; it requires verified mutual TLS and explicitly initialized stores.
`--packet-delivery-profile reliable` selects that profile. Normalized events retain
their existing spool/receipt contract. Independent processors keep separate analysis,
output and deduplication state. Optional signed shared policy reconciles filters
across cold backup processors.

See [processor failover and reliable packets](../../docs/PROCESSOR_FAILOVER.md) for
relay origin delegation, source/receiver YAML, receipt scopes, offline provisioning,
shared policy, encryption, operational limits and optional LI authority.

Raw packet forwarding and remote packet subscriptions negotiate support for either 8-bit or 32-bit link-layer codes. Missing capability information means 8-bit support (`0..255`); mutually negotiated 32-bit support preserves wider codes, including SLL2 (`276`). The selected width stays fixed for that connection. A legacy upstream raw fallback without stream negotiation remains limited to 8 bits.

Hunter raw-packet spool limits use the exact environment prefix `LIPPYCAT_HUNTER_PACKETS_SPOOL_` with suffixes `MAX_BYTES`, `MAX_RECORD_BYTES`, `MAX_READ_BYTES`, `MAX_AGE`, `MAX_RECORDS` and `MAX_LOSS_RANGES`. These values override the corresponding YAML `hunter.packets.spool` leaves; there are no dedicated flags. Counts require unsigned decimal text or native YAML integers. Empty, null, wrongly typed, negative and overflowing values fail before listeners, stores or capture. A valid higher-priority value can override an invalid lower-priority value. Explicit resource settings, including zero, require reliable packet delivery.

For the raw-packet spool, `max_bytes: 0` and `max_age: 0` mean unlimited retention by that limit. `max_age` otherwise requires a non-negative Go duration with explicit units; a nonzero value that rounds below one nanosecond is rejected. `max_record_bytes: 0` selects 4 MiB (maximum 32 MiB). `max_read_bytes: 0` selects the larger of 16 MiB and the record limit; an explicit read bound must cover one maximum record and cannot exceed 128 MiB. `max_records: 0` and `max_loss_ranges: 0` each select 4096, with a maximum of 65536. These are existing store limits, not delivery or performance guarantees.

Packets outside the selected width are rejected. Ordinary forwarding counts these rejections as packet loss; reliable raw batches remain retained and pending under the configured retention rules. Numeric preservation does not guarantee a decoder or virtual-interface support for that link type.

### Graceful shutdown

`--shutdown-drain-timeout-ms` defaults to `5000` milliseconds; `--shutdown-timeout-ms` defaults to `10000`. Their YAML keys are `hunter.shutdown_drain_timeout_ms` and `hunter.shutdown_timeout_ms`; their exact environment variables are `LIPPYCAT_HUNTER_SHUTDOWN_DRAIN_TIMEOUT_MS` and `LIPPYCAT_HUNTER_SHUTDOWN_TIMEOUT_MS`. Explicit flags override environment, YAML, then defaults. Values must be positive decimal integer milliseconds within the platform integer and duration range, with drain no greater than total. Invalid selected values fail before startup.

The command installs its shutdown owner before resourceful hunter construction and protocol setup, including the optional VoIP RTP admission session. A stop during those phases starts the same two budgets and cancels unfinished setup. Successfully installed native workers retain their accepted-work lifetime. Constructor/setup calls and any partial cleanup remain owned until they actually finish; a deadline result does not authorize a replacement session or release their resources.

The first stop request fences new capture, registration, reconnect, replacement and replay-pass setup. Already accepted work can drain through its existing authenticated lane under its original identity and unexpired authority. Shutdown does not renew leases or grant new selection. Revocation, expiry, authenticated rejection and genuine disconnection remain effective; reliable custody stays retained when publication is no longer authorized.

Both budgets start at that first request; repeated signals do not extend them. Drain expiry cancels accepted work and stops waiting for remote delivery, preserving unacknowledged durable custody. The total budget includes cleanup and final status publication. A final heartbeat uses only the pinned ready registration; it cannot reconnect to obtain a new lane. Cleanup also joins the heartbeat sender and receiver; a final status acknowledgement alone is not an owner join.

Shutdown distinguishes `incomplete_delivery`, `cleanup_failure` and `deadline_exceeded` from clean completion, while preserving original failure causes. A deadline result with `owner_joined=false` leaves resources exclusively owned by the still-running cleanup owner. Partially constructed resources, protocol sessions and persistent stores remain with that owner until their users and cleanup actually finish; the command never forces a store closed underneath a worker. Later cleanup failures are logged because the returned deadline result cannot be changed.

### Terminal failures

A terminal hunter capture, producer, storage or setup failure preserves its first cause before shutdown begins. Shutdown results retain that cause, including when the total deadline expires before cleanup joins. Later failures or healthy processor acknowledgements do not clear it. Any heartbeat still sent reports `ERROR` ahead of `STOPPING` or queue/drop warnings.

Joined native cleanup and final resource-close failures remain visible in the hunter command result alongside the original run error. Inspect every reported cause when cleanup fails; a retry failure does not replace or hide an earlier failure. Cleanup that finishes after a deadline result reports its failures in local logs.

A newly registered hunter starts at `WARNING` pending a source health report. Not-connected, idle, connecting, negotiating, retrying, waiting and unknown producer states remain `WARNING` until ready. A terminal or source fault has highest priority as `ERROR`; otherwise cancellation or a stopping/stopped producer reports `STOPPING`. Only a connected producer with permitted capture authority proceeds to the existing pressure/drop checks and `HEALTHY` status.

`WARNING` can also mean blocked capture authority while transport remains connected. An expired required authority produces a recoverable warning without canceling the run, latching a terminal failure or renewing authorization. A freshly accepted policy can restore readiness. A warning therefore does not by itself establish queue overload.

Committed losses under configured retention policies and ordinary user cancellation are nonfatal. Cancellation during a policy transition is benign only when no storage failure accompanies it. Terminal event-sink faults and live event-producer sequence exhaustion stop the run. Sequences never wrap and identities are never fabricated; the final valid identity remains eligible to drain.

A capture read failure after readiness preserves its source and original backend cause, cancels peer readers, and returns after reader cleanup joins. Live reader EOF is a fault; offline EOF and intentional cancellation are benign. Capture errors expose safe source and operation text without including backend diagnostic text. Tap preserves the same checked cause, and the generic live `sniff` command reports checked capture failures to its caller.

A terminal connection-manager configuration failure stops the hunter even while it waits for shared policy or event negotiation. A processor candidate rejecting authentication, TLS, policy or the requested profile remains an attempt failure and follows the configured failover behavior; it does not by itself make every candidate unusable. Selection status keeps the last attempt failure through cooldown and reports ingress/policy negotiation only after successful registration.

New hunters offer heartbeat generation version `1`. A compatible processor selects version `1` and issues an opaque 32-byte token for that registration. Every heartbeat echoes the token; the stream keeps one hunter ID and token, with only one active heartbeat stream per registration. A heartbeat with a wrong or obsolete token, including a delayed first heartbeat from an old registration, is rejected before health or statistics change. Malformed or unsupported negotiation fails closed. The private, ephemeral token correlates stream ownership; it does not replace authentication or capture authorization.

Version `0` with an empty token remains an explicit legacy compatibility mode; a new hunter logs `WARN` when it is selected. A new processor pins an established legacy stream to its original registration and refuses it after replacement, but a delayed first legacy heartbeat remains unfenced. Legacy compatibility therefore does not provide the negotiated generation guarantee. Heartbeat fencing changes no packet custody or event delivery contract.

In event-forwarding mode, on a terminal source failure, a ready registered heartbeat lane is retained while capture, policy receivers and event-dispatch work stop. The hunter attempts one final `ERROR` report with pending-loss metadata under the configured send timeout, then cancels and joins control transport before releasing spool ownership. It makes no new registration for this report. Disconnection, transport failure or caller cancellation can prevent delivery. Inspect local exit errors and logs; a stored remote snapshot does not guarantee current freshness or delivery of pending events.

### Capture totals

The source's `packets_captured` total counts each successfully read original record before reconstruction, selection or queue admission. Queue refusal, deferred fragments and the absence of a connected consumer do not erase those captures. Reconstructed SIP packets, derived views, events and transport retries do not add captures. The cumulative total lasts for one hunter or tap run and survives route or capture-buffer replacement.

Kernel receive/drop statistics and the processor's received-packet total have separate populations. A processor can receive fewer products than original source records, particularly with fragment reconstruction or event forwarding. Legacy drop counters can overlap; summing them does not yield a unique count of lost original packets.

On best-effort route cancellation, the packet envelopes in an already dequeued batch waiting for send admission contribute once to `retirement_discards`. Batches in the shared memory queue remain available to a successor route. A failed RPC send already counted as a delivery drop is not counted again as retirement. This does not reset selection authority or discard reliable custody records.

During file replay, a failure finishing the previous input can prevent the hunter from processing the next packet it has already dequeued. The hunter counts that packet once in `capture_queue_retired_packet_products`. A failure publishing work after the packet entered analysis does not increment this counter. The processor exposes the source counter in hunter status and topology.

## Raw packet destination access

Use `--destination-access enabled|blocked`, YAML `hunter.destination_access`, or `LIPPYCAT_HUNTER_DESTINATION_ACCESS` to control the reliable raw-packet destination. Explicit flags override the exact environment variable, then the selected configuration file, then the `enabled` default. Only the strings `enabled` and `blocked` are accepted; empty, differently cased, whitespace-padded and non-string values are rejected.

Explicit use requires reliable raw packet delivery, packet forwarding without event fallback, a persistent packet spool, a configured receiver and verified mutual TLS. It does not configure event destination access.

Omitting the setting preserves a saved block. Explicit `blocked` is persisted before connection workers or native protocol analysis start. Explicit `enabled` can clear only the exact startup block for the complete producer identity after a fresh, nonce-bound signed grant from the same logical destination and pinned receipt authority. A readiness receipt or an older peer cannot enable a saved block. Reconnect, capture-epoch replacement and delayed callbacks cannot clear a newer block; a later authenticated denial requires another explicit request on restart.

On blocked startup, the hunter runs its control connection and retention maintenance, but defers native protocol constructors, packet capture and the raw producer. Existing retained custody and valid receipts remain effective. Configured retention commits exact loss coverage before deleting expired payload, including while disconnected. Blocking does not purge the spool. For deliberate offline payload removal, stop and join the hunter, then use [`lc rm packet-spool` or `lc rm event-spool`](../rm/README.md#offline-spool-purge). Purge commits exact loss coverage and a fresh block while preserving identity, sequence history and existing losses; it never acknowledges or enables delivery.

Bare RPC status errors, network failures and TLS failures do not persist a block. A denial must be a fresh signed decision for the exact source and destination, issued after source authentication. The current processor issues signed grants only; it does not yet issue signed denial decisions. A verified denial received from a compatible peer stops local production before durable block publication.

The `selected_packet_products` counter measures envelopes that survive selection when hunter or tap seals a packet batch, before queue or custody admission. The processor shows the current source count separately from received batch snapshots. Sending or replaying a sealed batch does not increment it. A present zero is measured. Event-only hunters and older peers can omit the field.

Reliable raw hunters report `raw_destination_refused_packet_products` as a cumulative source counter in heartbeat status and sealed batch statistics. It counts selected packet products that the destination policy refuses before raw sequence assignment. The processor carries heartbeat and received batch observations separately. The counter is independent of transport loss, retention loss and custody receipts. A reported zero means the reliable raw owner observed no refusals in its current lifetime. Older sources, best-effort delivery and local tap omit this diagnostic.

## Forwarding Modes

`--forward-mode packets` is the compatibility default. It sends selected raw
packets and leaves canonical protocol analysis to the processor, preserving
central PCAP writing, packet views, virtual-interface output, and any feature
that needs payload bytes.

`--forward-mode events` runs normalized DNS, TLS, HTTP, SMTP, RADIUS, DHCP, NTP, SSH,
file-metadata, and connection analysis at the hunter and sends metadata events only. No raw
packet bytes or file content are carried by the event transport. This reduces
upstream bandwidth and limits disclosure, but the processor cannot reconstruct
PCAPs, feed packet views or a virtual interface, redo analysis with a different
policy, or recover packet evidence that was not retained at the edge.

```bash
sudo lc hunt --no-filter-policy allow -P processor:55555 -i eth0 --forward-mode events \
  --event-delivery-profile reliable \
  --event-spool-dir /var/lib/lippycat/event-spool \
  --event-destination-id central-events --event-trusted-cert central.crt \
  --tls-cert node.crt --tls-key node.key --tls-ca ca.crt
```

Reliable delivery durably spools unacknowledged batches; `memory-only`
acknowledges processor queue admission and can lose admitted events if the
processor crashes. Bound the spool with `--event-spool-max-bytes` and
`--event-spool-max-age`; exhaustion defaults to `drop_oldest`, with exact loss
ranges reported, or can use `drop_new`.

SSH events retain initial banner/KEXINIT evidence and role-aware HASSH values.
Unsupported optional peers report compatibility loss; required streams must
negotiate or use configured packet fallback. See [SSH observations](../../docs/SSH.md).

### DHCP/NTP and inventory events

DHCPv4 and NTP time messages are produced independently of log sinks, one event
per accepted message. Bounded host/service inventory is enabled by default for
all observed eligible unicast hosts and services. Optionally restrict subjects
with `--inventory-local-cidrs 192.0.2.0/24,2001:db8::/32`, or disable inventory
with `--inventory=false`. Use the same policy when comparing hunter and
processor/tap analysis. Inventory requires positive handshake or bidirectional
UDP evidence; service records also require decoded protocol evidence and a
reliable responder. Events appear as soon as that evidence is available.
Processors do not remotely distribute these settings. Optional unsupported kinds
report compatibility loss;
required kinds must negotiate or use the explicit packet fallback.

The shared `--inventory-*`, `--dhcp-association-*`, and `--ntp-association-*`
flags bound state and retention. See the [network observation guide](../../docs/manual/src/part5-advanced/structured-protocol-logs.md#network-observations)
for defaults, scope/epoch isolation, partial observations, and privacy.

In live hunter and tap event analysis, the local capture clock controls how long a DHCP or NTP request can match a reply and when the same host or service can appear in inventory again. A reply timestamped before its request cannot establish a match. At the configured deadline the association expires. Events retain the physical capture times. Packets received from another node and packets read from a file advance separate clocks.

During file replay, an accepted DNS query starts its response window at the furthest capture time the pass has reached. The same clock governs how long a reused transaction ID remains ambiguous. An ambiguous response has no measured RTT. A uniquely matched response uses the original query and response timestamps to calculate RTT.

File replay measures connection and TCP reassembly inactivity from the furthest capture time the pass has reached. For example, with a ten-second idle timeout, a connection starts at second 0 and another flow advances the pass to second 8. An accepted segment from the first connection arrives next with timestamp 5. The connection is still available at second 16. Events keep the packets’ recorded times.

During file replay, a qualifying DHCP retransmission refreshes an existing request using the furthest capture time the pass has reached. A reply with an earlier capture timestamp than the request still fails association. A late retry cannot restore an expired association. Duplicate NTP requests do not extend their association lifetime.

Before upgrading a hunter with pending spooled events, drain the spool with the previous build and configuration for every file replay profile. For live capture, drain it when ESP normalization or inventory is enabled, or when the event analysis profile can process DHCP/NTP datagrams. The hunter refuses to resume pending events under a different analysis policy. After the spool drains, the new build can start a fresh producer session. This applies to reliable and memory-only event delivery when a spool is in use.

Local RADIUS capture uses the same elapsed-time clock as the live capture source. A response can inherit request attribution only before the transaction deadline. The reported first-seen time still comes from the original request packet.

With live RTP admission enabled, hunter and tap use the capture source’s elapsed time to expire pending SDP evidence, including a reliable SIP provisional response waiting for PRACK. Repeated acknowledgements have the same time limit. Capture timestamps, authorization checks and retirement of an old call keep their own timing.

The YAML off switch is `events.inventory.enabled: false`. Inventory CIDRs filter
observed subjects, not packet capture or connection/protocol analysis work.
Inventory logs remain optional; packet-mode hunters retain their existing capture
path, while events-mode hunters run analysis for their upstream event consumer.

In `hunt`, inventory, DHCP, NTP, SSH and DNS analysis limits resolve from an explicit CLI flag, the documented `LIPPYCAT_EVENTS_*` environment variable, YAML, then the existing default. Counts and byte limits require positive decimal integers; durations require explicit units, with zero allowed only for DNS debounce. DNS thresholds must be finite numbers in `[0,1]`. YAML lists require string elements; flags and environment lists use CSV. An empty inventory CIDR list includes all eligible subjects, while malformed CIDRs, ports or selected values stop startup before debug listeners, capture or stores. In `hunt dns`, an explicitly supplied shared analysis-port list must agree with the dedicated capture/parser port list.

### Authenticated event receiver binding

Start the immediate receiver with the same logical ID advertised by its senders. The sender’s `--event-trusted-cert central.crt` must pin this receiver’s presented leaf key.

```bash
lc process --listen :55555 --id central \
  --event-ingress-profile reliable \
  --event-ingress-destination-id central-events \
  --event-ingress-wal-dir /var/lib/lippycat/event-ingress \
  --tls-cert central.crt --tls-key central.key --tls-ca ca.crt --tls-client-auth
```

Reliable event senders, processor upstream relays and reliable receivers require an explicit immediate-receiver binding and verified mutual TLS. Bound event modes reject `--event-fallback-to-packets`. Legacy unbound `memory-only` operation remains available; packet mode remains the compatibility default.

Configure `--event-destination-id` and `--event-trusted-cert` together on each sender or upstream relay. The certificate must be a single PEM certificate for the receiving service. Its SHA-256 SubjectPublicKeyInfo fingerprint pins the actual TLS peer leaf key, in addition to normal certificate verification. Route addresses may change only within the same logical destination and pinned authority. IDs contain 1–256 printable ASCII characters without whitespace.

On the receiver, set `--event-ingress-destination-id` to the same logical ID and enable verified client-certificate authentication with `--tls-client-auth`, `--tls-cert`, `--tls-key` and `--tls-ca`. Binding metadata and the authenticated receiver header are checked before event payload is sent or received. An ACK means the immediate receiver’s queue admission or WAL custody under the selected profile; it is not a signed central or downstream-consumer receipt.

Bound sender manifests, journals and session policy use version `2`. Bound receiver checkpoints use version `3` with a destination-bearing WAL header; older readers reject these formats before replay. Sparse loss receipts retain their own custody and deduplication state. Sender destination and pinned authority, and receiver logical destination, remain immutable after all payloads drain.

Wrong destination or pinned key and nonempty legacy stores without a binding are refused before recovery mutation; retained backlog is not automatically relabeled. Preserve the directory and drain with the old deployment and original configuration, or quarantine it unchanged. Empty legacy sender storage may start a new bound producer identity. Use a separate directory for an authority change. Preserve the complete directory after an uncertain commit and reopen it with the same binding for recovery.

Hunter sender settings use `hunter.events.destination_id` and `hunter.events.trusted_cert`, or `LIPPYCAT_HUNTER_EVENTS_DESTINATION_ID` and `LIPPYCAT_HUNTER_EVENTS_TRUSTED_CERT`.

Explicit flags override the documented environment variables, then YAML, then defaults. Both sender binding settings default to empty and must be supplied together; receiver identity also defaults to empty.

### Event destination access

Use `--event-destination-access enabled|blocked`, `hunter.events.destination_access`, or `LIPPYCAT_HUNTER_EVENTS_DESTINATION_ACCESS` to control the bound event destination. Explicit flags override the environment, then YAML, then defaults. Values are exactly `enabled` or `blocked`. Explicit use requires event forwarding to a configured processor, a logical destination and certificate pin, verified mutual TLS, and a persistent event spool. Omitting the setting preserves a saved block even though the default is `enabled`.

Event spool checkpoints and journal metadata with duplicate or case-equivalent JSON field names are rejected before recovery changes files, including earlier storage versions. Such metadata cannot choose a different destination or turn a saved block into enabled access. Preserve the complete directory unchanged for explicit recovery; do not edit keys, remove access state or relabel retained work. Valid earlier formats and unique legacy extension fields retain their existing compatibility rules.

An explicit `blocked` request is persisted before connection workers and event analysis start. An explicit `enabled` request can clear only the exact block saved at startup, after the current producer receives an accepted Open over verified TLS from the matching logical receiver and pinned authority. Reconnect, producer replacement and delayed callbacks cannot clear a newer block; a later rejection requires another explicit request on restart.

While blocked, the hunter stops packet analysis for event production and refuses new delivery-identity assignment across producer replacement. Events already assigned retain exact omission accounting; retained payload, valid receipts and loss-only delivery remain under custody. A joined maintenance worker enforces configured age retention without a connected processor or accepted Open, committing exact loss before deleting expired payload. Storage or loss-capacity failure stops forwarding instead of deleting unaccounted custody.

Only `Unauthenticated` or `PermissionDenied` from the same event stream after verified destination headers and TLS binding persist `authentication_rejected` or `permission_denied`. The current connection and producer policy are checked before persistence, and the rejected stream is retired. Network failures, TLS failures, pre-header status errors and errors from separate operations cannot establish this proof.

### Reliable event spool operation

Hunter event-spool byte capacity defaults to `1073741824` bytes (1 GiB); `0` means unlimited logical byte capacity. An explicit `--event-spool-max-bytes` value overrides `LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_BYTES`, then the normalized selected YAML file, then the default. The YAML key is `hunter.events.spool.max_bytes`; `events.spool.max_bytes` is a file alias only, with no additional environment alias.

Accepted values range from `0` to `18446744073709551615` (unsigned 64-bit). CLI values, environment values and quoted YAML strings require ASCII decimal digits only; leading zeros in text are decimal. Signs, prefixes, whitespace, suffixes, fractional/exponent notation, empty text and overflow are rejected in these textual values. Native YAML values must decode to a nonnegative integer; floating-point values, booleans, `null` and collections are rejected. Invalid selected values stop startup before debug listeners, stores or capture; a valid higher-priority value can override an invalid lower-priority value. This validation applies only to hunter event-spool byte capacity; retention and storage accounting are unchanged.

Hunter event-spool age defaults to `24h`; explicit `0` means unlimited. An explicit `--event-spool-max-age` value overrides `LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_AGE`, then the normalized selected YAML file, then the default. The YAML key is `hunter.events.spool.max_age`; `events.spool.max_age` remains a file spelling alias, with no additional environment alias.

Use a nonnegative Go duration string such as `30m`, `1.5h`, `1h30m`, `0`, `0s`, or `0.0s`, without surrounding whitespace. YAML also accepts integer `0`; nonzero bare integers, floating-point values, booleans, `null`, and collections are rejected. Negative spellings, including `-0s`, and nonzero strings that Go would truncate to zero, such as `0.5ns` or `+0.5ns`, are rejected so they cannot silently disable the age limit. Empty, malformed, or overflowing durations are also rejected before hunter stores or capture start. A valid higher-priority source can override an invalid lower-priority value. This validation applies only to hunter event-spool age.

```bash
sudo env LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_AGE=6h \
  lc hunt --processor processor:55555 -i eth0 \
  --tls-ca ca.crt --tls-cert node.crt --tls-key node.key --forward-mode events \
  --event-destination-id central-events --event-trusted-cert central.crt
```

Before an upgrade that changes the event analysis policy fingerprint, drain
pending records using the prior version and original configuration. Verify all
pending batches are acknowledged before stopping it. Incompatible pending records
block startup under the new policy. Preserve the spool and reopen it with the
prior version to finish delivery; records are never silently discarded or
reinterpreted during an upgrade.

Each encoded spool record payload is limited to 4 MiB by default, even when
`--event-spool-max-bytes=0` makes the total logical spool unlimited. The final
record, including carried loss reports, must also satisfy the event transport's
collection and range limits. Keep the processor's
`--event-ingress-max-batch-bytes` at least as large as the sender record limit.
An oversized event is rejected before a record is published; reliable mode
retains its exact loss coverage for delivery. If that coverage cannot fit with
a normal event batch, the hunter sends bounded loss-only batches rather than
truncating it. If neither the event nor its loss report can be persisted, the
hunter stops normal forwarding instead of acknowledging unrecorded loss.
Pending fragmented coverage is capped at 65,536 normalized ranges or count-only
losses and 16 MiB of encoded statistics. Reaching either metadata bound also
stops admission explicitly until durable loss carriers drain; it never grows
the manifest without limit.

The spool uses immutable record files plus a versioned active-set manifest
checkpoint and checksummed mutation journal. The checkpoint and committed
journal, rather than every record file present in the directory, define pending
delivery.
Startup replays complete journal transactions, ignores only an incomplete final
append, and migrates a fully valid legacy record directory before accepting new
events. Interior corruption, missing referenced records, unsafe manifest paths,
mixed or ambiguous legacy sessions, and unsupported formats fail startup while
leaving the evidence in place.

Only one process may own a spool directory. Point each hunter instance at a
separate directory and do not edit, copy individual files from, or run a second
instance against a live spool. Checkpoint replacement and journal commits are
synced before they become successful logical mutations. If a later sync makes
durability uncertain, the spool blocks sends, mutations, and cleanup; stop the
hunter and reopen the same directory so recovery can resolve the visible
complete state. Do not clear the directory or reuse the affected sequence.

`--event-spool-max-bytes` applies to logical pending bytes: immutable records
still referenced by the active set. Physical disk use can be higher because an
already committed ACK or eviction may leave an unreferenced record or temporary
file after cleanup failure. Such files are retryable orphans, never pending
events; startup and later safe mutations retry their removal. Monitor free disk
space separately from the logical limit. A startup error names the failed path
and operation: stop any competing owner first; otherwise preserve the complete
directory for diagnosis or restore it as a unit. Move it aside and start empty
only after explicitly accepting the reported undelivered events as loss.

Event capability and analysis policy are negotiated. Bound event modes fail closed and reject packet fallback. Only unbound `memory-only` compatibility mode may explicitly allow `--event-fallback-to-packets`, subject to protocol-specific restrictions. Packet mode remains the default for packet-only peers.

Treat normalized metadata and spool files as sensitive evidence: use TLS/mTLS,
restrict filesystem access, encrypt storage where required, and size retention
to policy. Edge filtering and event mode reduce transferred content, but host,
path, address, certificate, and file metadata can still contain personal or
credential-adjacent data.

## Commands

### `lc hunt` - General Hunter Mode

Captures packets selected by the applicable filters and forwards them to the processor. With no applicable filters, the default `deny` policy forwards none.

**Processor Selection:**

Configure either a scalar processor or an ordered candidate list.

- `-P, --processor` - Single processor address (host:port)
- `--processors` - Ordered processor addresses (comma-separated)
- `--processor-attempt-timeout` - Connection setup deadline (default: `10s`)
- `--processor-reconnect-attempts` - Current processor retry count (default: `1`; `0` advances immediately)

**Hunter Configuration:**

- `-I, --id` - Unique hunter identifier (default: hostname)
- `-i, --interface` - Network interfaces to capture (comma-separated, default: any)
- `--read-file` - Ordered file input; repeat once per literal path (conflicts with explicit live capture settings)
- `--replay-count` - Total file-list passes, including the first (default `1`; requires file input)
- `-f, --filter` - BPF filter expression
- `--snaplen` - Captured bytes per packet (default: 262144; range: 1..1048576)
- `--no-filter-policy` - Selection with no applicable filters: `deny` (default) or explicit `allow`
- `-p, --promisc` - Enable promiscuous mode
- `--esp-null` - Decapsulate ESP as NULL-encrypted using ESP trailer/SPI validation (off by default)
- `--esp-heuristic` - Decapsulate ESP by sniffing payload content for SIP (off by default)
- `--esp-icv-size` - ESP integrity check value size for either decoding mode. Use `-1` for automatic detection or a fixed size of `0`, `8`, `12` or `16` bytes.

Use `LIPPYCAT_ESP_NULL` and `LIPPYCAT_ESP_HEURISTIC` for environment overrides. The hunter ignores unprefixed variables with those names. When both switches are enabled, explicit ESP-NULL mode takes precedence.

All hunter commands resolve ESP ICV size from an explicit `--esp-icv-size`, then `LIPPYCAT_ESP_ICV_SIZE`, then YAML `esp_icv_size`, then `-1` (automatic). Supported byte counts are `-1`, `0`, `8`, `12` and `16`; zero explicitly selects no ICV bytes. CLI, environment and quoted YAML values use signed decimal integers without whitespace, prefixes or fractional notation; native YAML values must be integers. Empty, null, wrongly typed, overflowing and unsupported values fail before debug listeners, capture or stores, even when ESP normalization is disabled. A valid higher-priority value may override an invalid lower-priority value. The unprefixed `ESP_ICV_SIZE` environment variable is not an alias. Other capture commands retain their existing ESP parsing.

Hunter startup diagnostics report the configured ESP mode (`disabled`, `explicit-null` or `content-heuristic`), the configured ICV byte count and automatic or fixed ICV policy. They describe the owned configuration, not observed decoding success, encryption or integrity authentication. Embedded hunters without an owned ESP candidate report unavailable settings instead of reading global configuration again.

ESP normalization reuses heuristic confirmation only within the same observation source, ordered VLAN/VXLAN/ESP path, directed IP endpoints and SPI. IPv6 continuation context also requires the matching fragment ID; a continuation without that context stays opaque. Matching SPI or fragment IDs from another source, tunnel or endpoint do not transfer interpretation state. These checks isolate local decoding state and do not authenticate encrypted traffic.

ESP-NULL capture remembers a confirmed inner protocol for five minutes and IPv6 fragment continuation context for 30 seconds. At either deadline a continuation needs fresh evidence to decode. Live capture measures elapsed time within the capture generation. File replay ages these entries only when the capture timeline advances. Both kinds of context share 4,096 entries across the live interfaces or files in one pass. Live capture logs when the limit is reached and declines new context while the table is full. File replay stops at the record that would exceed the limit.

Nonfragment packet capture uses an explicitly negotiated original-packet view profile (`packet_view_profile: 1`). Packet bytes, link type, capture lengths and timestamp describe the physical observation. A bounded, versioned recipe records validated VXLAN extraction or ESP-NULL transport rewriting; receivers replay that recipe for analysis without borrowing local configuration or earlier confirmation traffic. The recipe grants no capture, selection or LI authority. Invalid supplied recipes are rejected without falling back to another interpretation.

With packet view profile `1`, a complete physical frame can carry an IPv4 fragment through up to 16 validated VXLAN and ESP-NULL decoding steps. The last step extracts the fragment’s Ethernet frame from VXLAN. The hunter matches the inner fragment, and the processor writes the physical outer frame with its original link type, lengths and capture time. Each forwarding hop needs profile `1`. By default, a datagram assembled from several physical records travels as one derived packet.

The representation stays fixed for each registration and stream, including relays and monitoring subscriptions. A peer that selects legacy profile `0` cannot receive original-plus-recipe products: best-effort forwarding rejects and counts the whole batch, reliable delivery retains custody, and an incompatible monitoring subscription fails explicitly. Existing retained packets without a recipe keep their historical interpretation. A completing fragment alone cannot represent the original bytes of a reconstructed packet.

**Performance Tuning:**

- `-b, --buffer-size` - Packet buffer size (default: 10000)
- `--sip-buffer-size` - SIP priority-lane size (`0` automatically matches
  `--buffer-size`; default: `0`)
- `--sip-priority-promotion-max-flows` - Maximum bidirectional TCP SIP scheduling promotions (default: 4096)
- `--sip-priority-promotion-idle-timeout` - Positive promotion idle duration (default: `120s`)
- `--sip-priority-port-hints` - Allow configured cleartext ports as scheduling hints (default: `false`)
- `--sip-priority-partial-prefix-hints` - Allow packet-local partial TCP SIP prefixes as scheduling hints (default: `false`)
- `--sip-priority-cleartext-ports` - Cleartext ports for optional port hints (comma-separated; default: `5060`)
- `--batch-size` - Packets per batch sent to processor (default: 64)
- `--batch-timeout` - Batch timeout in milliseconds (default: 100ms)
- `--batch-queue-size` - Batch queue capacity (default: 1000 batches; 0 = automatic 1000)
- `--slow-interval-ms` - Minimum data send spacing during SLOW, in milliseconds (default: 100)

All hunter commands resolve `pcap_timeout_ms` from `LIPPYCAT_PCAP_TIMEOUT_MS`, then legacy `PCAP_TIMEOUT_MS`, then YAML, then the `200` millisecond default. There is no dedicated CLI flag. Values must be unsigned decimal integers from `0` to `2147483647`; explicit zero selects `200` milliseconds. Empty, negative, malformed, wrongly typed and overflowing values fail before debug listeners, stores or capture startup. A valid higher-priority value can override an invalid lower-priority value. The resolved request is copied into live capture rather than reread from global configuration. Startup diagnostics report requested and effective configured milliseconds and configured source scope; configured offline-file input marks it inapplicable and reports no effective read timeout. A live backend that cannot accept the typed request rejects startup before opening its handle. This setting does not guarantee operating-system wakeup timing.

**VoIP Filtering:**

- `--enable-voip-filter` - Enable GPU-accelerated VoIP filtering at edge
- `--gpu-backend` - GPU backend: `auto`, `cuda`, `opencl`, `cpu-simd` (default: auto)
- `--gpu-batch-size` - Batch size for GPU processing (default: 100)

**Pattern Matching Algorithm:**

- `--pattern-algorithm` - Pattern matching algorithm: `auto`, `linear`, `aho-corasick` (default: auto)
  - `auto`: Selects Aho-Corasick for 100+ patterns, linear scan otherwise
  - `linear`: O(n×m) linear scan - simple, low memory, good for <100 patterns
  - `aho-corasick`: O(n+m+z) Aho-Corasick automaton - ~265x faster at 10K patterns
- `--pattern-buffer-mb` - Unsupported in the hunter: explicit requests are rejected, including `64`. Omitting the legacy flag does not enforce a pattern-memory budget.

All hunter commands resolve `LIPPYCAT_VOIP_PATTERN_ALGORITHM`, then YAML `voip.pattern_algorithm`, then `auto`. For `hunt voip`, `--pattern-algorithm` overrides those sources. Only the native strings `auto`, `linear` and `aho-corasick` are accepted. Invalid values are rejected before debug, capture, storage or network startup; valid higher-priority values can override malformed lower-priority values. The selected algorithm configures the CPU SIP user, phone and SIP URI matchers with or without acceleration and survives policy replacement.

Every hunter command rejects explicit `LIPPYCAT_VOIP_PATTERN_BUFFER_MB` and `voip.pattern_buffer_mb` settings; `hunt voip` also rejects explicit `--pattern-buffer-mb`. This includes the old default `64`, because pattern-memory budget enforcement is not implemented. Omit this setting; the legacy omitted default does not enforce a memory bound. Sniff and tap pattern controls retain their current behavior.

### Retained capture input bytes

Hunter and tap each have a shared capture input budget of `67108864` bytes by default. Set it with `--capture-payload-bytes`, the role’s environment variable (`LIPPYCAT_HUNTER_CAPTURE_PAYLOAD_BYTES` or `LIPPYCAT_TAP_CAPTURE_PAYLOAD_BYTES`), or YAML (`hunter.capture_payload_bytes` or `tap.capture_payload_bytes`), in that order of precedence. Enter a positive unsigned 64-bit decimal byte count. Invalid values stop startup before capture or storage opens. In the typed hunter and tap configuration, zero selects the default. A standalone shared packet buffer keeps its legacy unbounded behavior when the byte limit is omitted.

A hunter owns one forwarding queue payload pool across capture and connection
generations. Its default is `67108864` bytes. Set a positive
`hunter.forwarding_payload_bytes` in YAML or
`LIPPYCAT_HUNTER_FORWARDING_PAYLOAD_BYTES` in the environment. The environment
takes precedence. An explicit zero is rejected. Zero in the typed API selects
the default. The pool covers queued capture input, merger output, collector,
incomplete batch, reconnect-persistent memory queue and sender. It includes
original and analysis bytes, full-packet RADIUS bytes, encoded metadata,
retained filter IDs, detached selection proofs and decoded RADIUS metadata.
Best-effort overflow replay also includes its retained source IDs and interface
names. Shared or overlapping backing counts once while queue owners overlap.
Protocol parser buffers, serialization and encryption scratch, and durable
storage have independent owners. Process RSS is a separate measurement. The
capture input limit and its regular and SIP shares also apply.

The forwarding pool covers queued signed selection proofs and signed batch policy bytes. A batch reserves its policy when admitting its first packet. The reservation follows the pending batch through sender replacement. Restored disk batches reserve their policy in memory until handoff or disposal.

Queued learned capture evidence uses the forwarding pool at its encoded size, including signed candidate proofs. Disk replay transfers that charge from its decode budget to the decoded packet.

For selected TCP SIP originals, the forwarding byte budget covers every retained physical TCP segment or IP fragment and the reconstructed SIP view. Shared backing bytes count once across pending products. File replay fails promptly if one selected product cannot fit alongside its current input record.

Before generic local analyzer metadata is encoded for forwarding, its encoded bytes, detached summary and Details strings, and logical descriptors reserve the same forwarding byte allowance. The encoded span then counts as shared backing; the remaining metadata allowance stays charged through the last consumer. Replacing metadata must fit both representations until the replacement succeeds. Configured byte pressure can therefore refuse a packet whose raw bytes alone would fit. Finite tap flushes partial batches and waits for consumers; when pinned raw data and metadata cannot coexist, it returns a resource error while preserving earlier selected packets. Input-dependent SMS retains metadata under the existing shared SIP retention owner; its encoded queue payload still counts in the forwarding pool. This is a logical active-retention bound; unrelated parser state, transport serialization/encryption scratch and process RSS remain separate.

In version 2, `packet_queues.holdings_available` distinguishes measured no active owners from unavailable or older reports. Typed rows show held packet references and batch holdings in producer staging (partial batches and sealed batches awaiting admission or retirement), dequeued sending, reliable replay, receipt verification and native processing. Registry epochs identify role aggregates across current, candidate and retiring owners; owner counts and capacities come from the actual contributing instances. Missing capacities are unavailable, while explicit zero is measured zero. Copies may overlap within and between roles; these counts are neither unique original-packet counts nor byte totals. The shared forwarding reservation remains the unique backing, replay-credit and metadata allowance observation. These samples do not affect selection, custody or flow control.

`best_effort_handed_off_packet_products` counts packet-product envelopes in successful whole-message best-effort sends. It is cumulative within the source statistics epoch across route replacement; repeated sends can count the same original again. It proves local handoff, not unique remote acceptance or durable custody. Reliable delivery, native tap and older peers report this value as unavailable. An active best-effort owner can report measured zero. The legacy forwarded total keeps its profile-dependent meaning; do not add it to this diagnostic or compare it as a common completion stage across profiles. Heartbeat and received-batch snapshots remain separate observations.

Reliable packet replay uses the same forwarding pool. Before reading a committed retained record of encoded size `R`, the sender reserves conservative credit of `3 × R` bytes for its read/decrypt/decode population and its pending batch plus receipt-verification copy. The credit stays reserved through pacing, PAUSE and receipt handling until both local ownership references are released; connection cleanup retires any remaining reference only after its sender and control workers join. Credit remains distinct from exact retained-array backing in queue diagnostics. Parsed objects and independent protocol, serialization and validation workspace remain separately bounded; this is not a process-memory limit.

Temporary replay-credit pressure retries without reading the record or holding the store lock while waiting. Existing loss, expiry and destination controls continue to run. If a record’s required credit cannot fit `hunter.forwarding_payload_bytes`, replay reports the resource error and retains custody; budget refusal itself does not acknowledge, discard or rewrite the record. Existing configured retention can still retire data through its normal durable loss path. No relationship between the configured maximum record size and the forwarding limit is imposed: admission uses the actual committed record size.

Best-effort disk overflow replay reserves three times the encoded record payload length before reading. The forwarding pool accounts for packet backing, full-packet RADIUS copies, encoded queued metadata, and the allowance for detached metadata summaries, descriptors and `Details` strings. Replay reserves any additional metadata credit before allocating the native summaries and removing the disk record. Temporary pressure leaves the record available to retry. Replay discards and counts a record whose admission requirement exceeds the configured limit. Bounded serialization, encryption and wire-read scratch remain separate from the forwarding pool.

Local selection proofs use the shared forwarding pool in memory and while their packet bytes wait on disk. A successful spill and replay transfer each proof's metadata charge through final send or disposal. Decode admission includes proofs already held by the disk buffer when deciding whether the head record can fit after other owners release their reservations.

A hunter or native tap with a forwarding payload pool reports `forwarding_payload_refused_packet_products` in source status and sealed batches. It counts one selected packet product when the staging byte allowance is full or too small and the producer abandons that product. For finite replay this includes a raw input and selected output that cannot fit together. A temporary wait followed by success leaves the count unchanged. Policy refusals, cancellation, separate metadata preparation, and disk replay have distinct outcomes. Hunter legacy drops already include these refusals. Native tap retains its existing live drop, parser-original, and finite completion accounting, so this counter must not be added to packet-loss totals.

`forwarding_metadata_refused_packet_products` counts observations abandoned when the forwarding byte allowance cannot accommodate a separate metadata preparation. The count includes a finite tap whose new metadata cannot coexist with the retained original or the metadata it replaces. The source reports a measured zero once it owns the allowance. Successful retries, encoding errors, cancellation, and combined packet-and-metadata staging refusals leave this count unchanged. Ordinary capture keeps its existing drop accounting. A retained protocol original can have a separate parser-owned loss report for the same observation.

After a hunter opens its best-effort disk overflow writer, `best_effort_disk_capacity_refused_packet_products` counts packet products discarded because the batch would exceed the configured overflow byte limit. `best_effort_disk_write_failed_packet_products` counts products discarded when creating, writing or closing an overflow file fails. Both counts are included in `batch_queue_refused_packet_products` and the legacy drop totals. A successful spill or an encoding refusal increments neither count. Heartbeats and sealed batches carry separate snapshots from the same source epoch.

After a hunter opens its best-effort disk reader, heartbeats and sealed packet batches report two cumulative counts for that source counter epoch. `best_effort_disk_replay_discarded_packet_products` counts known packet products discarded by the reader and is already included in `batch_channel_drops`. `best_effort_disk_replay_discarded_unknown_records` counts discarded records for which the reader has no trusted packet count. Temporary read deferrals leave both counters unchanged. Pending products discarded when a route closes contribute to the retirement counters. A source that has never opened a best-effort disk reader omits both fields.

When a best-effort disk buffer closes, `best_effort_disk_shutdown_discarded_unknown_records` counts pending overflow records with unknown packet counts settled during shutdown. `best_effort_disk_retirement_discarded_unknown_records` counts the same kind of record when a forwarding route retires. Both use record units and the source counter epoch. A source with a disk buffer reports measured zero until a discard occurs. Route replacement can report the settled count in later heartbeats and batches. Final shutdown settling after the connection closes is visible in the local close log.

Regular input may occupy at most `floor(3 × total / 4)` bytes, while SIP-priority input may use the whole shared pool. A SIP packet routed or demoted to the regular lane uses the regular share. Each reserved input keeps one byte reservation while waiting for a lane, through its input lane and the merger’s pending handoff; entering the merged output releases that input reservation. Oversized input cannot be admitted. Existing packet-slot capacities still apply. Buffer snapshots report actual input usage and limits in bytes separately from packet-slot occupancy. Before byte admission, a blocked caller still owns its current record outside the pool. This budget does not bound backend read buffers, unadmitted caller records, merged output, downstream collectors, reassembly state, kernel buffers or total process memory.

Queue diagnostics use `packet_queues` version `2`. Forwarding reserved bytes are reported as separate backing intervals, disk replay credit and conservative scalar-preparation/metadata allowance (`metadata_bytes`, including measured zero). Readers also accept version `1`, whose reserved total contains only backing and credit and whose metadata field is absent. These overlapping owner observations are not heap/RSS measurements, packet loss or values to add across input and forwarding pools.

**Disk Overflow Buffer:**

- `--disk-buffer` - Enable disk overflow buffer for extended disconnections
- `--disk-buffer-dir` - Directory for buffer files (default: /var/tmp/lippycat-buffer)
- `--disk-buffer-max-mb` - Maximum disk buffer size in binary MiB (default: 1024; 0 = automatic 1024)

**Upstream Forwarding:**

- `--forward-mode` - `packets` (default) or `events`
- `--event-fallback-to-packets` - Permit fallback only in unbound `memory-only` event mode
- `--event-delivery-profile` - `reliable` (default) or `memory-only`
- `--event-destination-id` / `--event-trusted-cert` - Logical receiver and certificate pin (required for reliable events)
- `--event-destination-access` - `enabled` (default) or `blocked`; explicit enable requires authenticated Open
- `--event-spool-dir` - Recoverable event spool directory
- `--event-spool-max-bytes` - Logical spool byte limit (default: 1073741824; 0 = unlimited)
- `--event-spool-max-age` - Spool age limit (0 = unlimited)
- `--event-spool-exhaustion-policy` - `drop_oldest` (default) or `drop_new`

**TLS/Security (TLS enabled by default):**

- `--api-key` - Optional processor API key (requires TLS); also `LIPPYCAT_HUNTER_API_KEY` or YAML `hunter.api_key`
- `--tls-cert` - Path to client TLS certificate (for mutual TLS)
- `--tls-key` - Path to client TLS key (for mutual TLS)
- `--tls-ca` - Path to CA certificate for server verification (required for TLS)
- `--tls-skip-verify` - Skip TLS certificate verification (INSECURE - testing only)
- `--insecure` - Disable TLS encryption (must be explicitly set, NOT RECOMMENDED)

### `lc hunt dns` - DNS Hunter Mode

DNS hunter mode captures and forwards DNS queries/responses to the processor.

Generic `hunt` DNS field matching remains packet-local and requires a complete valid UDP message or exactly one complete length-prefixed TCP message. Dedicated `hunt dns` packet mode also reconstructs split and coalesced TCP messages within its shared retention limits. It matches question names, answer owner names and CNAME targets, retaining and forwarding each original captured packet at most once. It does not forward synthetic reconstructed packets. Link padding outside the declared IP envelope is permitted.

Dedicated TCP DNS field selection requires an observed SYN to establish the framing generation; data without that SYN needs independently captured IP or explicit no-filter authority, without inferring a message boundary. A coalesced original requires a surviving DNS match for every message it contains, unless independently captured IP or explicit no-filter policy authorizes that original. Inherited filter IDs include only IDs common to every message owner. Capture-predicate lifetimes are rechecked at producer admission and sealing. Final policy rejection is distinct from analysis failure and packet loss.

Dedicated DNS event forwarding also requires an observed SYN before a TCP DNS
message can reach domain selection. The TCP-capable reliable profile is
`dns-completed-selection-v2`. Before switching, drain pending version 1 records
with their original build and configuration or use a separate spool.
`--udp-only` uses `dns-completed-selection-v1`.

**Features:**

- DNS query/response capture
- Domain pattern filtering at edge
- DNS tunneling detection forwarding
- UDP and TCP DNS support

**DNS-Specific Flags:**

- `--dns-port` - DNS port(s) to capture, comma-separated (default: `53`)
- `--udp-only` - Capture UDP DNS only (ignore TCP DNS)

DNS command settings use explicit flags, then the named environment variable,
then YAML, then defaults. Ports must be a comma-separated list of decimal values
from 1 through 65535; duplicate ports are rejected.

| Flag                 | YAML key                  | Environment variable               | Default    |
| -------------------- | ------------------------- | ---------------------------------- | ---------- |
| `--dns-port`         | `hunter.dns.ports`        | `LIPPYCAT_HUNTER_DNS_PORTS`        | `53`       |
| `--dns-buffer-bytes` | `hunter.dns.buffer_bytes` | `LIPPYCAT_HUNTER_DNS_BUFFER_BYTES` | `67108864` |
| `--dns-max-sessions` | `hunter.dns.max_sessions` | `LIPPYCAT_HUNTER_DNS_MAX_SESSIONS` | `100000`   |
| `--udp-only`         | `hunter.dns.udp_only`     | `LIPPYCAT_HUNTER_DNS_UDP_ONLY`     | `false`    |
| `--detect-tunneling` | `dns.detect_tunneling`    | `LIPPYCAT_DNS_DETECT_TUNNELING`    | `true`     |

Explicit `--dns-notices` / `events.dns.notices` settings retain precedence over
the legacy tunneling switch. Configured DNS ports apply to capture and canonical
native DNS analysis.

With `--forward-mode events`, DNS domain filters run after complete UDP or
length-delimited TCP reconstruction. Every question name, answer owner and CNAME
target participates; each completed message is selected independently. Rejected
DNS messages do not produce related tunneling notices. Connection and inventory
observations remain independent. Configured ports restrict event analysis even
when a detector suggests DNS elsewhere, and `--udp-only` disables TCP DNS event
reconstruction. Packet fallback is rejected for this profile. Pending records
from an earlier profile must be drained using that profile before switching.

DNS event correlation observes validated questions before output filtering and
requires matching capture scope, transport endpoints, transaction ID, opcode and
all questions. TCP also requires the same native connection generation. Reused
IDs, missing questions/timestamps and unmatched responses remain unassociated.
The tracker bounds queries and tombstones together to 10000 entries, 16 MiB of
logical metadata and a 30-second capture-age horizon. Unclocked taints wait for
the next known capture observation before that horizon starts. Capacity refusal
or unavailable capture time can delay new association; independent admitted queries remain usable. Capture
and policy replacement clear this state; transport reconnect preserves it.
These correlation limits are separate from the DNS analysis retention budget.

`--dns-buffer-bytes` defaults to 67108864 bytes (64 MiB); `--dns-max-sessions` defaults to 100000 active TCP sessions. Both apply to packet and event modes and require strictly positive integers that fit the native integer range. Explicit flags override `LIPPYCAT_HUNTER_DNS_BUFFER_BYTES` / `LIPPYCAT_HUNTER_DNS_MAX_SESSIONS`, then `hunter.dns.buffer_bytes` / `hunter.dns.max_sessions` in YAML, then defaults. Settings are validated before debug, capture or network setup.

The DNS byte and session budgets are shared across all capture sources and namespaces in one producer. Packet mode includes retained originals, framing, metadata and selection evidence; event mode includes native connections and descriptors, provenance, capture marks and sequence ranges, application buffers, queued reassembly pages and message projection workspace through selection and publication. The byte budget measures logical retained storage, not Go heap or RSS. Query correlation keeps its additional pending-query and byte limits within the shared allowance. Connection/inventory trackers, dispatcher queues, selector-owned state and idle allocator caches retain their separate bounds. The byte limit may refuse admission before the session limit is reached.

A refused TCP workspace, session or source admission requires a fresh SYN before that flow can resume analysis. Failure to retain metadata context may conservatively fence owners whose affected scope cannot be identified. Reservation refusals report analysis incidents. In packet mode, raw loss counts only unpublished originals that cannot be analyzed or retained; valid nonmatches are not loss, and independently authorized originals already published are not counted again. In event mode, analysis-loss attempts are not kernel packet-loss, raw-packet-loss or event-sequence-loss counts. Malformed messages, framing gaps and conflicting retained bytes cannot supply DNS semantic selection.

Packet-mode DNS reports these lost originals in `dns_analysis_lost_original_records`. Hunter heartbeats and sealed packet batches sample this counter separately. DNS analysis incidents still report through `analysis_losses`. The DNS original-record counter is independent of the legacy drop total. Older hunters could report these DNS losses in `queue_losses`, which serves event dispatcher and sink accounting on upgraded hunters.

Canonical DNS analysis now projects the validated decoded message directly. This corrects answer offsets after multiple questions, uses distinct NS, PTR and CNAME targets, and preserves AD/CD flags. Complete strict wire validation remains required; no wire format, event schema or dependency changes are involved.

The analysis revision `network-observations-v6` changes policy fingerprints for every event profile, including non-DNS profiles. Pending records from an earlier version or an unversioned profile are preserved and refused by the new profile; drain them under their original version and profile. Once drained, the spool can rotate to the new profile.

**Example:**

```bash
# DNS hunter with TLS
lc hunt dns --no-filter-policy allow \
  --processor processor:55555 \
  -i eth0 \
  --tls-ca ca.crt

# DNS hunter UDP-only with custom port
lc hunt dns --no-filter-policy allow \
  --processor processor:55555 \
  -i eth0 \
  --dns-port 53,5353 \
  --udp-only \
  --tls-ca ca.crt
```

### `lc hunt email` - Email Hunter Mode

Use `hunt email --protocol smtp --forward-mode events` to send selected SMTP transactions. The hunter reconstructs the message on the configured SMTP port and applies sender, recipient and subject filters after the server approves DATA. A subject split across TCP segments can match. Without the server’s approval, or after a successful STARTTLS upgrade, payload text cannot supply an SMTP subject. Local content filters still apply when a remote IP rule matches.

Dedicated SMTP event framing requires complete physical capture records. The `smtp-completed-selection-v2` profile binds reliable backlogs to its port and filter settings. Drain pending version 1 records with the previous build and configuration before switching, or use a separate spool.

Hunter email packet mode supports plaintext `smtp`, `pop3`, `imap` and `all`. SMTP remains the default with ports `25,587`; POP3 defaults to `110` and IMAP to `143`. Combined mode requires disjoint server ports and shares one aggregate mail buffer, worker budget and observation clock across all three protocols.

Remote email-address selectors match the completed SMTP envelope sender and every recipient; subject selectors match the unfolded Subject header. Remote email and per-packet IP matches combine with OR, and local content filters must also match. The default empty-policy behavior is deny; `--no-filter-policy allow` permits an explicitly empty remote policy. Rules added or re-added after a contribution was captured cannot select its historical bytes. Selection is checked again at producer admission and batch sealing.

POP3 packet mode (`--protocol pop3`, default port `110`) selects completed `RETR` and `TOP` responses. Address selectors use a valid single `Sender` address, otherwise a single `From` address, and every valid `To`, `Cc` and `Bcc` recipient; subject selectors use the unfolded Subject header. Original command and response packets share the existing mail ownership and selection limits. Incomplete or refused retrievals cannot supply message-field matches. Successful `STLS` ends plaintext interpretation in both directions.

IMAP packet mode selects one complete, unambiguous `FETCH` full-message/header literal with captured closing syntax, or one checked `APPEND` message literal, only after its matching captured tagged `OK`. FETCH requires one positive 32-bit message number; `UID FETCH` requires the matching captured UID before the literal. Only a standalone full-message or header section is supported; ranges, sets, partial sections, multiple messages and extra requested attributes remain unavailable. Address and subject selectors use the same decoded header rules as POP3. Failed, incomplete, unsolicited or competing content cannot supply message-field matches. Captured successful `SELECT`/`EXAMINE` establishes mailbox context; mailbox atoms and quoted strings are supported, while mailbox literals remain unavailable. Pending or failed selection clears the prior mailbox context. Unavailable mailbox or command fields cannot match a local positive predicate. The command predicate uses `FETCH` (including `UID FETCH`) or `APPEND`. AUTH continuations remain control traffic. Successful `STARTTLS` ends plaintext interpretation in both directions.

Reliable SMTP packet forwarding preserves pending transactions across ordinary selector updates when capture restrictions stay unchanged. Retained originals require an uninterrupted matching rule. Changing the order of independently configured BPF alternatives or repeating one of them preserves the capture policy. Changing a restriction or signed capture authority starts a new capture generation. Event forwarding and mixed learned/RADIUS capture keep their existing policy boundaries.

Original packets, owner metadata and queued selection proofs count against the configured mail buffer limits. A captured original can span multiple SMTP transactions without slicing or duplication. Message-derived selection requires complete byte classification and a surviving selector for every owner, together with every applicable local content filter. Shared originals carry flow metadata; inherited filter IDs are the intersection across owners. Captured IP or explicit empty-policy authority can select a fully classified original before message completion when no local positive content filter applies. Control, unavailable and encrypted bytes require independent packet authority. Delayed completions and resets preserve later transactions, and queued proofs remain reserved until producer sealing or discard.

An admitted short capture with a checked outer IP layer and an unavailable TCP view can still retain its exact original through independent IP selection or an explicitly allowed empty policy. This requires no mandatory local content selector. The record carries no mail fields and does not enter a mail stream.

Reserved packet and selection queue capacity also counts against metadata, session and aggregate byte limits. Replacing a queue reserves both old and new storage temporarily. Remaining queue entries and detached leases keep their storage charged until release. A small byte budget may therefore refuse packets whose captured bytes alone would fit. Complete decoder and ancillary allocation accounting remains unfinished.

Mail reassembly page capacity and saved source-context backing consume the same session and aggregate byte allowances as native readers or retained originals. The allowance is shared across SMTP, POP3 and IMAP, both directions and all sessions of one owner. Page storage is reserved before copying; a saved context is charged once while any page retains it, and bytes return after consumption, integrity refusal or joined shutdown. Reassembly page-count limits still apply. The byte limit can therefore refuse queued or read-ahead data even when captured-original bytes alone would fit; raw PCAP output and independent selection keep their existing rules. These are logical active-retention bounds, not Go heap or RSS measurements.

Common selection evidence is reserved before construction, including both the previous and replacement proofs during an intersection. The mail buffer snapshot exposes `abort_reasons` for one buffer-store lifetime: each session contributes only its first abort cause. Later faults and shutdown cannot replace or duplicate that cause. Unknown reasons use `other`; counters stop at their maximum and set a sticky `saturated` flag when another increment cannot be represented. These session counts are separate from packet loss and intentional nonmatches.

Session descriptors and retained identity text are reserved before session admission against the per-session and aggregate byte limits. Their charge appears in `retained_session_bytes`, is included in retained metadata, and stays until workers, callbacks, leases and metadata owners release the session. This fixed charge does not consume the parser/proof content limit. Identity text is charged conservatively per session, including shared immutable text. An empty or failed session may therefore retain bytes even when it holds no packets.

Each retained original also reserves its identity descriptor, cloned interface/source-path text and immutable scope text before selection or packet cloning. Scope text is charged per retained reference, including shared immutable text. These bytes appear in retained metadata and total/admission byte usage, use the session and aggregate byte limits, and do not consume the parser/proof content limit. The charge follows the original through queueing, detached leases, discard and shutdown until release. A small byte budget may therefore refuse an original before selection even when its raw captured bytes would fit.

Admission also reserves packet ancillary arrays and any provenance descriptor, provenance source-path text and original/effective ancillary arrays. Known capture-stamp descriptors and immutable scope text are charged for each retained reference, even when shared. Provenance descriptors and array containers are copied independently with exact array capacity, preserving source facts and existing element references. These charges use the same session/aggregate limits outside the parser/proof content limit and travel with the original until release. Unknown ancillary referents and complete decoder allocation accounting remain unfinished.

Attached RADIUS observations are sized before selection callbacks and copied with independently owned text and exact-capacity arrays, including decoded attributes, vendor attributes, NAS data and direct/inherited criteria. Their complete retained charge follows the original through queues and leases until release, using the existing session and aggregate byte limits outside the parser/proof content limit. Copying preserves evidence values and does not grant selection authority. Unknown ancillary referents and complete decoder allocation accounting remain unfinished.

`--max-body-size` bounds the SMTP preview in bytes after UTF-8 sanitization. Invalid byte runs become replacement characters only when the complete character fits; previews never end inside a UTF-8 character. `body_truncated` records omitted preview content, while body size still counts observed content and original packet bytes remain intact. Body preview capture remains opt-in. Routine packet diagnostics include command names and numeric response codes without email addresses, subjects or body text.

Routine email startup diagnostics summarize content filters without logging sender, recipient, subject, mailbox, command or keyword selector text. Deliberately requested protocol stdout/JSON and structured `smtp.log` metadata retain their documented fields.

SMTP body previews preserve leading, consecutive and trailing empty body lines as normalized newline separators within the same byte limit. Preview content, truncation and body-size accounting reset for each transaction. Keyword filters search the subject or the retained preview; disabled body capture and content beyond the preview limit cannot supply a body keyword match.

With `LOG_LEVEL=DEBUG`, native SMTP writes a local `SMTP buffer stats` record on each 30-second cleanup tick and once after shutdown cleanup. The `phase` field is `periodic` or `shutdown`; `buffer_stats` includes pending and shared ownership counts, retained-byte gauges and cumulative fixed first-abort categories. Shutdown snapshots may retain bytes while an external lease or callback still owns state. Records contain no paths, subjects, addresses or arbitrary reason labels.

Implicit TLS ports `465`, `993` and `995` are rejected. POP3, IMAP and `all` support packet forwarding only; event mode fails before startup. Local `--mailbox` and `--command` glob filters require `imap` or `all` and apply to completed IMAP messages. SMTP STARTTLS, POP3 STLS and IMAP STARTTLS ciphertext cannot satisfy plaintext content filters.

**Email-Specific Flags:**

- `--protocol` - `smtp` (default), `pop3`, `imap` or `all` for plaintext packet forwarding
- `--smtp-port` - Distinct decimal SMTP ports (default: `25,587`)
- `--pop3-port` - Distinct decimal POP3 ports (default: `110`); requires `pop3` or `all`
- `--imap-port` - Distinct decimal IMAP ports (default: `143`); requires `imap` or `all`
- `--mailbox`, `--command` - Local IMAP mailbox and message-command glob patterns; requires `imap` or `all`
- `--sender`, `--recipient`, `--subject` - Local glob patterns
- `--keywords` - Subject/body keywords; body matching requires explicit `--capture-body`
- `--capture-body` - Enable bounded body previews (default: `false`)
- `--max-body-size` - Preview byte limit from `1` through `2147483647` (default: `65536`)

Email settings resolve explicit CLI, exact `LIPPYCAT_HUNTER_EMAIL_*` environment variables, YAML `hunter.email` settings, then defaults. Explicit false overrides lower-priority body capture. Keywords never enable it implicitly. Invalid or unsupported settings fail before capture or the optional debug listener starts.

**Example:**

```bash
# Plaintext SMTP hunter
lc hunt email --no-filter-policy allow \
  --processor processor:55555 \
  -i eth0 \
  --tls-ca ca.crt

# SMTP-only hunter with sender filtering
lc hunt email --no-filter-policy allow \
  --processor processor:55555 \
  -i eth0 \
  --protocol smtp \
  --sender "*@suspicious.com" \
  --tls-ca ca.crt
```

### `lc hunt http` - HTTP Hunter Mode

HTTP packet-mode reader queues, pipe pumps, comparison ranges and chunk descriptors share the existing HTTP byte allowance across directions and capture sources. Reservations precede copying or allocation and remain until the last reader or pump reference ends, including after an integrity failure. A metadata-only refusal stops the affected generation without evicting another source. Copied reader payload is charged once; configured defaults and limits are unchanged.

HTTP hunter mode captures and forwards HTTP traffic to the processor for content analysis.

**Features:**

- HTTP request/response capture
- Host/path filtering at edge
- Method and status filtering
- TCP stream forwarding

HTTP hunter filtering reconstructs complete messages across TCP segments using captured request/response association. Selected original packets retain their bytes, lengths, timestamps and source identity. Every message sharing an original must satisfy local content filters; remote HTTP evidence must cover every owner. Independent IP or explicit empty-policy selection may forward unavailable HTTP payload only without local content filters. Unknown payload never acquires HTTP field evidence. HTTPS content filtering and TLS key delivery are unavailable: nonempty `--tls-keylog` or `--tls-keylog-pipe` settings fail before startup. HTTP event mode is available with `--forward-mode events`; it selects completed HTTP and associated file-metadata events while retaining independent connection and inventory observations. HTTP event mode rejects raw packet fallback.

Native HTTP field selection requires complete physical capture records. An independent raw packet match can still retain a short record when no local content filter must match.

Dedicated HTTP event framing requires complete physical capture records. The `http-completed-selection-v2` profile leaves pending version 1 records in their original spool. Drain them with the previous build and configuration before switching, or use a separate spool.

HTTP settings use explicit flags, then `LIPPYCAT_HUNTER_HTTP_*` environment variables, then `hunter.http.*` YAML values, then defaults. Supported suffixes/keys are `PORTS`/`ports`, `HOST`/`host`, `PATH`/`path`, `METHOD`/`method`, `STATUS`/`status`, `KEYWORDS`/`keywords`, `CAPTURE_BODY`/`capture_body`, `MAX_BODY_SIZE`/`max_body_size`, `BUFFER_BYTES`/`buffer_bytes`, `MAX_SESSIONS`/`max_sessions`, `MAX_HEADER_BYTES`/`max_header_bytes`, `TLS_KEYLOG`/`tls_keylog`, and `TLS_KEYLOG_PIPE`/`tls_keylog_pipe`. Empty selector values clear lower-priority selectors. Ports must be distinct decimal values from 1 through 65535; the preview byte limit must be positive.

Body preview matching requires `--capture-body` and inspects at most `--max-body-size` bytes (default 65536) across reconstructed body segments. Bytes from a coalesced next message are excluded. Selection waits for complete body framing and trailers; excess body bytes stream without enlarging the preview. Positive filters require available fields. Host matching folds ASCII case and removes numeric ports and terminal dots. Local path matching remains case-insensitive over the escaped origin path and optional query; remote `HTTP_URL` matching is case-sensitive. Only `*` is a wildcard; `?` is a literal query delimiter. Absolute remote URL patterns are rejected.

**HTTP-Specific Flags:**

- `--http-port` - HTTP port(s) (default: `80,8080,8000,3000,8888`)
- `--http-buffer-bytes` - Aggregate logical HTTP retention (default: `67108864`): retained originals/framing/metadata/proofs in packet mode; active framing/provenance/parser workspace in event mode. Packet retention also uses `--buffer-size`.
- `--http-max-sessions` - Maximum sessions and parser workers (default: `1000`)
- `--http-max-header-bytes` - Start/header/trailer limit per message (default: `1048576`)
- `--host` - Filter by host pattern (glob-style)
- `--path` - Filter by path pattern (glob-style)
- `--method` - Filter by HTTP methods (comma-separated)

Framing reservations precede worker admission; an insufficient byte envelope fails before capture. These bounds cover logical retained state, not physical Go heap or RSS. Remote `HTTP_HOST` and `HTTP_URL` selectors are advertised only by this concrete path.

**Example:**

```bash
# HTTP hunter
lc hunt http --no-filter-policy allow \
  --processor processor:55555 \
  -i eth0 \
  --tls-ca ca.crt

# HTTP hunter with host filtering
lc hunt http --no-filter-policy allow \
  --processor processor:55555 \
  -i eth0 \
  --host "*.example.com" \
  --http-port 80,8080 \
  --tls-ca ca.crt
```

Event mode uses a combined 1 MiB framing envelope per connection. Header and body-preview settings above that envelope fail before startup. Byte reservations can limit admitted sessions below `--http-max-sessions`; quota refusal stops affected framing without resynchronizing from a later header. New admission can require a fresh TCP connection. Analysis-loss diagnostics count refused reservations, not fabricated packet loss or missing-event sequence ranges. The HTTP byte budget is logical accounting, not an RSS bound; independent trackers, event queues, accepted file analysis and transport custody keep separate bounds.

### `lc hunt tls` - TLS Hunter Mode

TLS hunter mode captures TLS handshakes and forwards them to the processor for fingerprint analysis.

TLS event mode (`--forward-mode events`) reconstructs complete native hellos before applying SNI or JA3/JA3S/JA4 selection. It supports TCP splits, handshakes spanning TLS records and several hellos in one record or TCP payload. The configured `--tls-port` values govern both capture and this dedicated event profile; each completed hello is selected separately.

TLS event selection uses bytes from complete physical capture records. A shortened observation can still contribute to connection summaries. A later fully captured retransmission can supply the needed TLS bytes.

Pending TLS event framing uses the existing shared `events.reassembly.max_retained_bytes` allowance and connection bounds. A capture-policy generation change resets pending interpretation, so earlier bytes cannot supply a later generation’s positive match. Missing, conflicting or refused bytes cannot establish hello fields.

Dedicated `hunt tls` packet mode reconstructs split and coalesced hellos and forwards each selected original packet once, preserving its bytes, lengths, timestamps and source identity. Originals wait in capture order until every message owner is resolved, including shared TLS record headers and an incomplete successor message. Native framing requires an observed SYN; midstream data can forward only through independently captured IP or explicit no-filter authority.

Each message owner needs a surviving captured SNI or JA3/JA3S/JA4 match, unless original-local IP or explicit no-filter policy independently selects that original. Alternatives within one owner are combined, while every owner must remain selected. Flat inherited filter IDs contain only IDs common to every owner. Captured predicate lifetimes are checked again at producer admission and sealing; newly added or re-added rules cannot select older bytes. Final policy rejection remains distinct from analysis failure and packet loss.

Native TLS packet retention shares `events.reassembly.max_retained_bytes` (default 64 MiB) across original bytes, provenance, ownership graphs, selection proofs, reassembly pages and parser state. It uses the existing 100,000-session and five-minute idle bounds, with a combined 1 MiB application-retention limit per connection across both directions. The aggregate byte allowance is shared, not a separate allowance for each namespace or connection. It includes reusable bounded namespace workspace; totals below the native reservation minimum are rejected before startup. No new resource defaults are introduced.

Typed TLS packet metadata is published only when one original contains exactly one complete validated hello; split or coalesced originals remain flow-only. The generic `hunt` packet matcher still requires exactly one complete hello in its immediate payload. The shared framer also serves tap and processor event analysis. Original-contribution packet selection is available in dedicated `hunt tls` and `tap tls`.

The dedicated TLS event profile uses the `tls-completed-selection-v2` fingerprint. It requires fully captured physical records for TLS hello selection. Drain pending events from the earlier generic or version 1 dedicated TLS profile with their original build and configuration before switching. The new profile preserves pending records and refuses to resume them. After draining, the directory can start a fresh producer session.

TLS hello fields and fingerprints are published only after complete, unambiguous framing validation. Duplicate extensions, malformed enclosing lengths and malformed SNI, supported-group, point-format, signature-algorithm, ALPN or supported-version vectors are rejected. Unknown extension bodies remain opaque. Valid older hellos without extensions still receive fingerprints. Packet-local filtering needs a complete hello in the packet; stream event analysis can assemble TLS records and TCP segments. A HelloRetryRequest retains its own JA3S fingerprint but does not complete correlation, mark a TLS event as established or initialize final decryption keys.

JA3 and JA3S use the hello’s wire legacy version, independently of the advertised or selected version shown as `Version`. Canonical JA3S preserves every server extension ID in wire order, including GREASE values; client JA3 excludes GREASE. Earlier builds could use the selected TLS 1.3 version in JA3S or omit server GREASE extensions. Regenerate affected stored JA3S values and `tls_ja3s` filters using the corrected recipe; legacy and corrected fingerprints are not matched interchangeably.

**Features:**

- TLS ClientHello/ServerHello capture
- JA3/JA3S/JA4 fingerprint extraction
- SNI filtering at edge
- Efficient forwarding to processor

**Note:** SNI and fingerprint filtering is managed by the processor and pushed to hunters.

**TLS-Specific Flags:**

- `--tls-port` - TLS port(s) to capture, comma-separated (default: `443`)

`--tls-port` overrides `LIPPYCAT_HUNTER_TLS_PORTS`, which overrides the YAML key
`hunter.tls.ports`. The default is `443`. Values must be a comma-separated list
of decimal ports from 1 through 65535; duplicate ports are rejected. These ports
control capture and the dedicated TLS event profile.

**Example:**

```bash
# TLS hunter
lc hunt tls --no-filter-policy allow \
  --processor processor:55555 \
  -i eth0 \
  --tls-ca ca.crt

# TLS hunter with multiple ports
lc hunt tls --no-filter-policy allow \
  --processor processor:55555 \
  -i eth0 \
  --tls-port 443,8443 \
  --tls-ca ca.crt
```

### `lc hunt voip` - VoIP Hunter Mode

VoIP hunter mode provides intelligent call buffering and filtering:

VoIP capture controls resolve explicit flags, then exact environment variables, then YAML under `hunter.voip`, then defaults. Environment suffixes after `LIPPYCAT_HUNTER_VOIP_` are `UDP_ONLY`, `SIP_PORTS`, `RTP_PORT_RANGES`, `SIGNALLING_POLICY` and `MEDIA_POLICY`; the corresponding YAML keys use lowercase suffixes. Defaults remain `false`, empty port strings, `matched` signalling and `local` media.

Explicit false and empty port strings replace lower-priority settings. Empty policy strings retain the default policy. Boolean text must be a full `true` or `false` word; YAML booleans may also use native boolean values. Port and policy settings must be strings. Null, numeric, list and object values are rejected before capture, storage or network startup. A valid higher-priority value can override a malformed lower-priority value.

Buffered live RTP keeps its own capture interface, link type, timestamp and record lengths. This also applies when SIP on another interface in the same configured mirror domain selects the call.

**Features:**

- SIP header extraction (From, To, P-Asserted-Identity)
- SDP parsing for RTP port discovery
- Per-call packet buffering (SIP + RTP packets)
- Filter matching using processor-provided filters
- Selective forwarding (only matched calls sent to processor)
- TCP SIP reassembly with buffering
- BPF filter optimization for high-traffic networks

**Preserve live IP fragments**

For live `hunt voip`, `--preserve-fragment-originals` sends the original IPv4 or IPv6 records over verified mutual TLS. The terminal processor verifies reconstruction, processes one logical datagram and writes each original record to configured PCAP output in its arrival order within the group. Both delivery profiles confirm stream readiness for the live capability before capture starts. LI handover, learned capture and packet-monitor subscriptions reject live fragment groups.

Best-effort live forwarding works directly or through one or more compatible packet relays. Configure the relays' packet upstreams and [delegate the original hunter ID at each hop that receives from a relay](../../docs/manual/src/part3-distributed/processor-failover.md#authenticate-relay-origins). The route confirms the original-packet view, live fragment version and origin authorization before capture starts. Each origin uses a separate bounded stream. The terminal processor owns analysis and PCAP output for the whole stream. The hunter keeps pending best-effort packets in memory. Durable spools and signed custody receipts apply to reliable delivery.

With `--packet-delivery-profile reliable`, use `--packet-ack-scope=central` to forward through compatible relays. Pin the terminal destination and its receipt-signing certificate. Every hop uses verified mutual TLS and pins `live_fragment_originals_version: 1` to its packet registration. At each processor that receives from a relay, `processor.relay_origins` must allow that relay to carry the original hunter ID. The hunter verifies the terminal processor's signed readiness for a central route. Relays forward the original records and custody receipts. The terminal processor verifies and commits each group before signing its receipt. See [reliable packet setup](../../docs/manual/src/part3-distributed/processor-failover.md#retain-reliable-raw-packets).

Reliable forwarding uses spool format 6 at the hunter and custody format 5 at the terminal processor, including through relays. A prepared spool requires the live capability even when the flag is omitted. A route that cannot confirm the live version leaves pending groups in the origin spool. The live capability is independent of the file replay profiles. Keep the complete store directories for recovery with compatible binaries.

The datagram requires independent selection. All contributing fragments must arrive on the same capture handle under one current policy publication. The exact kernel filter must admit every contributor. SIP or RTP port restrictions can exclude later IP fragments, which typically lack a transport header.

**BPF Filter Optimization Flags:**

- `--udp-only` - Capture UDP only, bypass TCP SIP (reduces CPU on TCP-heavy networks)
- `--sip-port` - Restrict SIP capture to specific port(s), comma-separated
- `--rtp-port-range` - Custom RTP port range(s), comma-separated (default: 10000-32768)

SIP ports must be between 1 and 65535. Whitespace around a port is allowed. Empty list members fail startup. An exact empty `--sip-port` value clears a lower-priority port setting. The same rules apply to comma-separated `start-end` ranges in `--rtp-port-range`.

Use `hunt voip --udp-only --forward-mode events` for UDP-only live capture or file replay. The hunter rechecks each unfragmented UDP packet before sending a connection summary for selected SIP or RTP. VoIP event forwarding requires exclusive event delivery.

For fragmented UDP, ordinary VoIP event forwarding requires `matched` signalling and `local` media. This applies to both UDP-only and TCP-capable profiles. In native live capture and finite file replay, the capture filters must admit every IPv4 or IPv6 fragment of the datagram. The hunter analyzes the complete UDP datagram once if it independently matches selection. The connection summary counts the verified original packets, their total IP bytes and the UDP payload bytes. It reports the earliest and latest capture times when every fragment has a timestamp. A fragmented datagram selected solely through an existing call association cannot produce an event.

For live capture, `hunt voip -i eth0 --forward-mode events` supports TCP SIP connection summaries on named interfaces with native Ethernet capture. For file replay, use `hunt voip --read-file capture.pcap --forward-mode events`. Both modes count complete unfragmented originals and complete IPv4 or IPv6 Ethernet fragment groups that reconstruct verified TCP segments. Capture filters must admit every contributing fragment. Both modes require ordinary `matched` signalling and `local` media. Each counted record must contribute to exactly one directly selected SIP message. The summary uses physical packet counts, IP and TCP payload bytes, and capture times.

The ordinary UDP-only event profile now uses version 2. Live and finite TCP-capable event profiles each use version 3 and have distinct spool policies. Before upgrading an affected profile, drain pending events with the previous binary and its configuration, or choose a separate spool for the new profile. Pending events retain their original profile. Packet forwarding and signed custody profiles keep their existing versions.

With SMS keyword filtering and signalling enabled, a dependent SIP reply
contributes to connection summaries only while the original multipart match
remains valid and before its deadline. A conflicting retransmission ends that
match. Before upgrading an affected reliable event profile, drain pending
records with the previous binary and configuration or use a separate spool.

For live capture and file replay, `hunt voip` uses `voip.call_expiration_time` to expire inactive calls. This applies to packet and event forwarding, including UDP-only capture. Set a positive Go duration with a unit, such as `90s` or `5m`. The hunter rejects an explicit zero. `LIPPYCAT_VOIP_CALL_EXPIRATION_TIME` overrides the selected YAML value, which can also be written as `hunter.voip.call_expiration_time`. On omission, the hunter uses the active VoIP profile. The balanced profile uses `5m`.

Run `lc show config --effective --protocol voip` with `--source live` or `--source offline` to inspect `voip.call_expiration_time`. The report shows the duration, its effective value in nanoseconds and its source. A source of `default` means the active VoIP profile supplied the duration.

**TCP SIP Connection Limit:**

`--tcp-max-streams` sets `voip.max_streams` (default `0`, unlimited). A positive
value caps active buffered TCP SIP connections; both directions share one slot.
When the cap is reached, new connections or fully idle rearm attempts are
rejected and their SIP data is discarded. Discarded connections can still
occupy reassembly pool entries until they close or are flushed, so this does
not cap pool entries or total process memory. A negative value is invalid.
The setting also works in YAML as `voip.max_streams`.

For `hunt voip`, set the TCP SIP stream limit with `--tcp-max-streams`, the environment variable `LIPPYCAT_VOIP_MAX_STREAMS`, or YAML `voip.max_streams`, in that order of precedence. Use an unsigned decimal count. An explicit zero overrides a file limit and allows unlimited streams.

The TCP SIP connection limit is shared across all observation domains and reassembly shards in one capture run. Both directions use one slot. When the limit is reached, new connections are refused and can retry after an existing connection releases its slot.

For `hunt voip`, `--tcp-sip-idle-timeout` overrides `LIPPYCAT_VOIP_TCP_SIP_IDLE_TIMEOUT`, then YAML `voip.tcp_sip_idle_timeout`. Omitted or zero values use the existing `120s` default. Positive text requires an explicit Go duration unit, such as `30s`; native YAML integer zero is also accepted. Nulls, booleans, floats, nonzero unitless numbers, negative spellings, overflow and nonzero values that truncate below one nanosecond are rejected before debug, capture or network startup. A valid higher-priority value can override an invalid lower-priority value. The resolved timeout reaches the SIP TCP stream factory; initial no-byte timers, state-specific timeouts and established-SIP retention keep their existing behavior.

**How It Works:**

1. Hunter captures SIP/RTP packets
2. Packets are buffered locally until call is identified
3. Filter subscription receives filters from processor
4. Buffered packets are matched against filters
5. Only matched calls (SIP + associated RTP) are forwarded
6. Reduces bandwidth by 90%+ for targeted monitoring

**Example:**

```bash
# VoIP hunter with TLS (TLS enabled by default)
lc hunt voip \
  --processor processor.example.com:55555 \
  --interface eth0 \
  --tls-ca /etc/lippycat/certs/ca.crt

# VoIP hunter with client certificate (mutual TLS)
lc hunt voip \
  --processor processor:55555 \
  --tls-cert /etc/lippycat/certs/hunter.crt \
  --tls-key /etc/lippycat/certs/hunter.key \
  --tls-ca /etc/lippycat/certs/ca.crt

# VoIP hunter with BPF filter optimization (UDP-only)
lc hunt voip \
  --processor processor:55555 \
  --interface eth0 \
  --udp-only \
  --tls-ca ca.crt

# VoIP hunter with specific SIP port
lc hunt voip \
  --processor processor:55555 \
  --interface eth0 \
  --sip-port 5060 \
  --tls-ca ca.crt

# VoIP hunter with custom RTP port range
lc hunt voip \
  --processor processor:55555 \
  --interface eth0 \
  --rtp-port-range 8000-9000 \
  --tls-ca ca.crt
```

**Filter Management:**

Filters are managed centrally by the processor and pushed to hunters via the filter subscription mechanism. Hunters do NOT configure filters locally - they receive them from the processor.

With processor-managed policy, updated peers bind `SubscribeFilters` to the hunter registration in both packet and event mode. Re-registering closes the old subscription. A delayed request from that registration receives `Aborted`, and the current subscriber continues to receive updates. See the [failover guide](../../docs/manual/src/part3-distributed/processor-failover.md#share-signed-filter-policy) for version compatibility.

**Wildcard Pattern Support:**

Filters support wildcard patterns for flexible matching:

| Pattern   | Type     | Description                           |
| --------- | -------- | ------------------------------------- |
| `alice`   | Contains | Substring match (backward compatible) |
| `*456789` | Suffix   | Matches any prefix + `456789`         |
| `alice*`  | Prefix   | Matches `alice` + any suffix          |

This is particularly useful for phone number matching where the same number may appear in different formats (E.164, 00-prefix, tech prefixes like `*31#`).

To add filters, configure them in the processor's filter file (see [cmd/process/README.md](../process/README.md#filter-management)).

## Security

Hunter transport switches use `--insecure`, `LIPPYCAT_HUNTER_INSECURE`, or YAML `hunter.insecure`, and `--tls-skip-verify`, `LIPPYCAT_HUNTER_TLS_SKIP_VERIFY`, or `hunter.tls.skip_verify`. Explicit flags, including `=false`, override the documented environment variable, then YAML, then the default `false`. Values must be full `true` or `false`, case-insensitively without whitespace; YAML booleans are also accepted. The root YAML `insecure` key is a fallback only when `hunter.insecure` is absent; opposite valid file values are rejected even with a higher-priority override. See [transport security settings](../../docs/SECURITY.md#transport-security-settings) for validation and compatibility details.

### Production Mode Enforcement

Set `LIPPYCAT_PRODUCTION=true` to reject both `--insecure` and `--tls-skip-verify` for hunters. The environment variable accepts `true` or `false` case-insensitively after trimming whitespace. Unset, empty, or whitespace-only values disable production mode; any other nonempty value stops startup without printing that value:

```bash
export LIPPYCAT_PRODUCTION=true
lc hunt --processor processor:55555 --insecure  # ERROR: --insecure not allowed
lc hunt --processor processor:55555 --tls-ca ca.crt  # OK (TLS is default)
```

### TLS Configuration

TLS is enabled by default. Hunters support three TLS modes:

**1. Server TLS (One-Way Authentication)**

Hunter verifies processor's certificate (default when `--tls-ca` is provided):

```bash
lc hunt --processor processor:55555 \
  --tls-ca /etc/lippycat/certs/ca.crt
```

**2. Mutual TLS (Two-Way Authentication) ⭐ Recommended**

Both hunter and processor verify each other:

```bash
lc hunt --processor processor:55555 \
  --tls-cert /etc/lippycat/certs/hunter.crt \
  --tls-key /etc/lippycat/certs/hunter.key \
  --tls-ca /etc/lippycat/certs/ca.crt
```

**3. Insecure Mode (No TLS) ⚠️**

Only for testing on trusted networks. Must explicitly disable TLS:

```bash
lc hunt --processor localhost:55555 --insecure
```

**Security Warning:** Displays prominent banner when TLS is disabled.

Hunters validate API keys and load TLS certificates, keys, and trust roots before opening capture, initializing persistent state, or starting VoIP admission. TLS credential/trust paths, TLS server-name overrides, and enabled certificate-verification skipping cannot be combined with `--insecure`.

### API Key Authentication

Use `LIPPYCAT_HUNTER_API_KEY` with a TLS connection when the processor requires an API key:

```bash
LIPPYCAT_HUNTER_API_KEY="$HUNTER_API_KEY" lc hunt \
  --processor processor:55555 --tls-ca ca.crt
```

An explicit `--api-key` overrides the environment, which overrides YAML `hunter.api_key`. Omit all three to send no credential. An explicitly empty value is an error. Keys must contain 1–4096 printable ASCII bytes. YAML values must be strings; whitespace is preserved. Invalid-value errors never echo the key. Hunters send the key as `x-api-key` on all data and management RPCs and streams, including reconnects. API keys require TLS.

See [docs/SECURITY.md](../../docs/SECURITY.md#tls-transport-encryption) for complete TLS setup.

## Resilience Features

Reliable raw delivery accepts an exact repeat of the most recently committed signed batch or loss receipt in the current stream. Repeats do not grant custody again or clear newer outstanding work.

### Disk Overflow Buffer

In best-effort packet mode, the legacy disk overflow buffer is available to every hunter protocol. Reliable raw delivery rejects this buffer and uses its own retained store; the event spool remains separate.

Best-effort memory and disk queues retain the original local selecting lifetimes until final send admission. Revoked IDs are removed; a packet with no surviving original alternative is discarded. Equivalent renewals preserve selection, but removing and re-adding a rule cannot restore old evidence. Signed capture grants and the configured SIP-all source policy retain their separate authority checks. Reliable committed records keep their immutable receipt and replay contract.

Ordinary processor-selected RTP in either queue must still resolve to the same active media rule at send admission. Removal, expiry, an ambiguous match or a replaced processor control session can invalidate the queued selection. Its lifetime evidence stays with the hunter process.

The best-effort overflow buffer belongs to its current process owner. Startup discards earlier batch files; this buffer does not provide restart recovery. Replay requires the original local admission sidecar, bound to the exact stored bytes and packet count. Missing or changed ordinary selection evidence fails closed. Use the separate reliable packet or event stores for their documented restart guarantees.

For the disk directory, an explicit `--disk-buffer-dir` overrides `LIPPYCAT_HUNTER_DISK_BUFFER_DIR`, then selected YAML `hunter.disk_buffer.dir`, then `/var/tmp/lippycat-buffer`. The selected value must be a nonempty string without a NUL byte. Spaces in paths are preserved; values are not trimmed. A selected wrong type, empty string or NUL byte is rejected before debug listeners, stores or capture start. A valid higher-priority value can override an invalid lower-priority value.

When enabled, hunters buffer packets to disk when the memory queue is full (during extended disconnections):

```bash
# Enable 2GB disk buffer
lc hunt --processor processor:55555 \
  --disk-buffer \
  --disk-buffer-max-mb 2048
```

**Behavior:**

- Memory queue holds ~64K packets (1000 batches × 64 packets)
- When memory queue is full, batches overflow to disk
- Disk buffer can hold millions of packets (1GB ≈ 15M packets)
- The sender drains older memory batches before the disk backlog
- FIFO ordering: Oldest packets sent first
- A full disk buffer refuses new batches without deleting admitted ones

**Use Cases:**

- Laptop sleep/resume scenarios
- Extended network outages (hours/days)
- Processor maintenance windows
- Network partition recovery

### Circuit Breaker

Automatically prevents connection thrashing when processor is down:

- Opens circuit after 5 consecutive connection failures
- Waits 30s before retry (prevents resource exhaustion)
- Half-open state: Limited test connections before full recovery

## Performance Tuning

### Capture Buffer Lanes

The capture buffer has regular, SIP-priority, and merged-output lanes. By
default, `--sip-buffer-size 0` gives the SIP lane the same packet capacity as
`--buffer-size`. A positive value sets an explicit SIP capacity, which can
reduce memory use at the cost of less protected burst headroom.

By default, a complete SIP method or response prefix promotes a bidirectional
TCP flow for scheduling. Continuation segments and connection controls then
retain priority; controls alone do not extend its payload idle deadline. The
promotion table holds at most 4096 flows with a `120s` idle timeout. At capacity,
the least recently active promotion is removed, with insertion order breaking
ties. These scheduling hints do not parse a SIP message, reassemble its content,
or grant permission to forward packets.

Port hints and packet-local partial TCP prefix hints are separately opt-in.
`--sip-priority-port-hints` permits nonempty TCP or UDP payload on the configured
cleartext ports; the default set is `5060`, excluding TLS port `5061`.
`--sip-priority-partial-prefix-hints` can promote a TCP flow from a partial prefix
within one packet; it does not combine packet payloads. An explicit empty
`--sip-priority-cleartext-ports ''` or YAML list `[]` disables port matches.

SIP priority and TCP queue ordering use the capture interface and the ordered VLAN and tunnel path. Two mirrored interfaces can share scheduling state when they have the same explicit observation domain and path. A SIP start on another VLAN cannot promote a continuation or hold it behind an unrelated handshake.

These settings use changed CLI flags, then their exact environment variables,
then YAML, then defaults. The YAML keys are under `hunter.sip_priority`:

| YAML leaf                | Environment variable                                  |
| ------------------------ | ----------------------------------------------------- |
| `promotion_max_flows`    | `LIPPYCAT_HUNTER_SIP_PRIORITY_PROMOTION_MAX_FLOWS`    |
| `promotion_idle_timeout` | `LIPPYCAT_HUNTER_SIP_PRIORITY_PROMOTION_IDLE_TIMEOUT` |
| `port_hints`             | `LIPPYCAT_HUNTER_SIP_PRIORITY_PORT_HINTS`             |
| `partial_prefix_hints`   | `LIPPYCAT_HUNTER_SIP_PRIORITY_PARTIAL_PREFIX_HINTS`   |
| `cleartext_ports`        | `LIPPYCAT_HUNTER_SIP_PRIORITY_CLEARTEXT_PORTS`        |

The flow limit is a positive decimal integer within the platform `int` range.
Idle time must be a positive Go duration with units; zero, negative, overflow and
values rounding to zero are rejected. Booleans accept only `true` or `false`
(case insensitive). YAML ports must be a list of decimal strings between `1`
and `65535`, such as `["5060", "5070"]`; CLI and environment ports use CSV.
Explicit false overrides lower-priority true. Invalid selected settings fail
before the optional debug listener starts.

The SIP counters describe successive outcomes rather than three independent
loss totals:

| Counter                        | Meaning                                                                                                                                 |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------- |
| `sip_priority_classified`      | Packets recognized and routed through the SIP-priority path, including packets later demoted or finally dropped.                        |
| `capture_buffer_sip_demotions` | Classified SIP packets rejected by the full priority lane but accepted by the regular lane. This is priority pressure, not packet loss. |
| `capture_buffer_sip_drops`     | Classified SIP packets rejected by both input lanes. This is final packet loss.                                                         |

The per-lane length and capacity fields identify which queue is saturated.

Finite buffers absorb bounded bursts. If traffic arrives faster than the
downstream pipeline can process it for a sustained period, increase downstream
throughput or narrow the capture filter instead of relying only on larger
queues.

### Batch Configuration

Batching controls how hunters aggregate packets before sending to processor:

```bash
# Low latency (send quickly, smaller batches)
lc hunt --processor processor:55555 \
  --batch-size 16 \
  --batch-timeout 50

# High throughput (larger batches, less frequent sends)
lc hunt --processor processor:55555 \
  --batch-size 256 \
  --batch-timeout 500

# Balanced (default)
lc hunt --processor processor:55555 \
  --batch-size 64 \
  --batch-timeout 100
```

**Guidelines:**

- **Low latency**: batch-size 16-32, timeout 50-100ms
- **Balanced**: batch-size 64-128, timeout 100-200ms
- **High throughput**: batch-size 256-512, timeout 500-1000ms

### GPU Acceleration

GPU flags require a CUDA build. Generic and VoIP hunters in every build also accept `hunter.voip_filter.enabled`, `hunter.voip_filter.gpu_backend` and `hunter.voip_filter.gpu_batch_size` in the configuration file; `cpu-simd` works without CUDA. Other protocol subcommands reject explicit `hunter.voip_filter` settings.

For generic and VoIP capture, use the environment prefix `LIPPYCAT_HUNTER_VOIP_FILTER_` or `LIPPYCAT_TAP_VOIP_FILTER_` with `ENABLED`, `GPU_BACKEND` or `GPU_BATCH_SIZE`. An explicit CUDA flag takes precedence over the environment, followed by the configuration file and the default. Use `true` or `false` for enablement and unsigned decimal digits for the batch size. For example, `010` selects ten and `0` overrides a file value.

Backend names must be `auto`, `cuda`, `opencl` or `cpu-simd`. Invalid names and malformed settings fail before debug listeners, stores or capture start. Valid but unavailable backends retain CPU fallback. Interface names and TLS roots and certificate-key pairs are checked early; device availability remains a capture activation check.

Enable GPU acceleration for VoIP pattern matching at the edge:

```bash
# Auto-detect best backend
lc hunt --enable-voip-filter --gpu-backend auto

# Request CUDA (NVIDIA GPUs)
lc hunt --enable-voip-filter --gpu-backend cuda --gpu-batch-size 200

# CPU SIMD only (no GPU)
lc hunt --enable-voip-filter --gpu-backend cpu-simd
```

**When to use:**

- High packet rates (>10,000 pps)
- Many concurrent SIP calls
- Hunter has dedicated GPU
- Want to minimize processor load

## Configuration File

Automatic configuration discovery checks `~/.config/lippycat/config.yaml`, `~/.config/lippycat.yaml`, and `~/.lippycat.yaml`, in that order.

An explicit `--config` path selects only that file. Otherwise, lippycat loads the first existing file in the list; missing automatic files are allowed. A selected file that cannot be read or parsed stops startup, without falling back or merging another file.

Here, `~` means the effective user's account home, resolved independently of `HOME` and `SUDO_USER`. Under `sudo`, automatic discovery therefore uses the effective account's home; use `--config` to select another account's file explicitly.

In YAML files, the root `voip`, `events`, `packets`, and `filter_policy` mappings are aliases of `hunter.voip`, `hunter.events`, `hunter.packets`, and `hunter.filter_policy`. Complementary nested settings merge recursively and are available under both spellings. Repeating a leaf is allowed only when its value and type agree; conflicting values or types, or a mapping paired with a scalar, stop startup. Diagnostics name the conflicting keys without printing their values.

Each family section must be a mapping. Explicit `null` leaves inside it still undergo the setting's normal validation. These aliases add no environment-variable names and do not apply to `http`/`hunter.http` or `processor` settings. Explicit CLI flags still override documented environment variables, then normalized file settings, then defaults.

Hunter raw-packet destination, receipt-certificate and spool text fields require strings; key references require typed objects and a list of prior keys. Nulls, scalar conversions and NUL-containing text fail before debug startup. Best-effort delivery rejects receipt/spool controls, including exhaustion policy and all key references. Reliable private storage forbids encryption references, including a legacy key ID; encrypted storage validates the active/prior IDs, paths, duplicates, four-prior-key bound and legacy membership before reading any key file. Existing limits and formats remain unchanged; certificate and key-material verification still occur during initialization.

Hunter `filter_policy` values are checked before debug listeners, stores or capture open. Text fields require strings; `sync_interval` accepts a unit-bearing duration string or integer nanoseconds, with zero retaining the five-second shared-policy default. Nulls, booleans, fractional numbers and malformed nested key references are rejected without printing their values. Hunters reject authority signing keys and replicas, and LI-owned policy requires `startup: wait`. Certificate loading, stored-policy verification and capture authorization still occur during their existing initialization steps.

Complementary sections can be split between the two spellings:

```yaml
voip:
  max_streams: 1000
events:
  inventory:
    enabled: false
hunter:
  voip:
    udp_only: true
  events:
    delivery_profile: reliable
```

Hunter settings can be specified in YAML:

```yaml
hunter:
  processor_addr: "processor.example.com:55555"
  id: "edge-hunter-01"
  interfaces:
    - "eth0"
    - "eth1"
  bpf_filter: "port 5060 or portrange 10000-20000"

  # Performance
  buffer_size: 10000
  sip_buffer_size: 0 # Automatic: match buffer_size
  sip_priority:
    promotion_max_flows: 4096
    promotion_idle_timeout: 120s
    port_hints: false
    partial_prefix_hints: false
    cleartext_ports: ["5060"]
  batch_size: 64
  batch_timeout_ms: 100
  batch_queue_size: 1000

  # VoIP filtering
  voip_filter:
    enabled: true
    gpu_backend: "auto"
    gpu_batch_size: 100

  # Pattern matching algorithm (for VoIP user/phone filtering)
  pattern_algorithm: "auto" # auto, linear, or aho-corasick

  # VoIP BPF filter optimization (for lc hunt voip)
  voip:
    udp_only: false
    sip_ports: "5060"
    rtp_port_ranges: "10000-32768"

  # TLS security
  tls:
    enabled: true
    cert_file: "/etc/lippycat/certs/hunter.crt"
    key_file: "/etc/lippycat/certs/hunter.key"
    ca_file: "/etc/lippycat/certs/ca.crt"
    skip_verify: false

promiscuous: false
```

Hunters report capture startup success only after every configured source has opened and installed its BPF filter. If any source or filter fails, startup stops locally and closes the entire generation before returning an error; no packets from that partial generation enter forwarding buffers. Source and operation remain visible in diagnostics, while sensitive backend and filter text stays redacted.

Hunter policy updates preflight the composed BPF expression, including local restrictions and transport exclusions, before changing application selectors or accepting an applicable signed revision durably. Confirmed source link types are checked when available. Candidates rejected by preflight preserve the installed policy and can be corrected and retried. Verified LI authority withdrawal still revokes capture even when the withdrawn rules cannot be compiled.

While a hunter’s live capture generation is running, policy preflight compiles on its existing source handles using their actual framing, snapshot length and device context. It opens no additional receivers, reads no packets and changes no installed filters or capture identity. An unavailable or expired active compiler rejects the update instead of falling back to a provisional check.

Before a hunter’s live capture starts or after its generation has fully stopped, ordinary preflight uses each configured device’s IPv4 netmask and local name resolution without opening receiving handles. Reported netmask or name-resolution failures are rejected before policy publication. Live-only BPF extensions remain deferred to actual installation; this indeterminate result can also hide a malformed suffix. Custom capture providers and configurations without device names retain context-dependent deferral to actual installation; such a diagnostic can hide another syntax error and does not prove validity. Before actual link types are known, preflight uses a provisional link-type catalog. File preflight checks initial headers without consuming packets; later PCAPNG interfaces are checked when encountered. Actual source installation remains authoritative, and these checks do not provide complete atomic rollback across application and capture installation.

Hunters retain a live source's interface index when the capture backend provides it. Missing indices remain unknown; no index is inferred from interface names or inner tunnel packets.

A processor registration response may omit its assigned hunter ID for legacy compatibility. A nonempty assigned ID must match the configured hunter ID; a mismatch stops setup before policy publication or connection readiness.

See the [hunter resource reference](../../docs/manual/src/appendices/config-reference.md#hunter-resource-settings) for all eight resource flag, environment, and YAML sources, strict integer syntax, units, and automatic values.

`--slow-interval-ms` sets the minimum spacing between data-batch send admissions during `SLOW` (default: 100 milliseconds). The first admission without prior send history is immediate; subsequent admissions use the last actual admission time, without an idle timer burst. `CONTINUE` and `RESUME` remove the delay; `PAUSE` blocks data admission, and returning to `SLOW` retains the deadline. Packet and event forwarding preserve this timing across reconnects within the running hunter. Pacing waits end on cancellation; event loss-only records bypass the SLOW data timer.

Reliable raw packet loss reports bypass both PAUSE and the SLOW data timer after readiness, including losses recorded while data admission is already blocked. Loss reports and their signed receipts leave the last data admission and forwarded-packet count unchanged.

Event producers and processor relays negotiate `loss_report_version: 1` during registration. This enables `ReportEventLosses` to carry an immutable original loss-only batch while `PAUSE` blocks ordinary event sending, even with earlier payload retained. Its receipt acknowledges only that report: it advances no ordinary batch/event frontier or cumulative ACK and removes no sender spool record. The original carrier remains pending and is sent unchanged in ordinary order after `RESUME`; only an ordinary cumulative ACK retires it. Reports do not release data admission or reset its `SLOW` timer. Peers selecting version `0` retain ordered loss delivery and provide no independent loss progress through `PAUSE`.

Application-filter attribution includes every matching rule ID for overlapping exact IP and CIDR rules, distinct phone rules sharing or overlapping suffixes, and multiple TLS fingerprint rules with the same value. An ID appears once even when both endpoints or repeated headers match. Each packet is evaluated against one stable policy snapshot, so a concurrent replacement cannot mix rule generations.

### Common Strings and Interfaces

The common hunter settings below resolve an explicit CLI flag first, then the exact documented environment variable, the selected YAML file, and the default. An explicitly present empty environment value is selected. Scalar YAML settings require strings: numbers, booleans, `null`, collections and NUL bytes are rejected without coercion. Invalid selected string types or mode/profile names stop startup before debug listeners, stores or capture; a valid higher-priority value can override an invalid lower-priority leaf. These rules apply to the listed common hunter settings.

| CLI flag                          | YAML key                                | Environment variable                             | Default                         |
| --------------------------------- | --------------------------------------- | ------------------------------------------------ | ------------------------------- |
| `--id` (`-I`)                     | `hunter.id`                             | `LIPPYCAT_HUNTER_ID`                             | `""`                            |
| `--interface` (`-i`)              | `hunter.interfaces`                     | `LIPPYCAT_HUNTER_INTERFACES`                     | `["any"]`                       |
| `--filter` (`-f`)                 | `hunter.bpf_filter`                     | `LIPPYCAT_HUNTER_BPF_FILTER`                     | `""`                            |
| `--tls-cert`                      | `hunter.tls.cert_file`                  | `LIPPYCAT_HUNTER_TLS_CERT_FILE`                  | `""`                            |
| `--tls-key`                       | `hunter.tls.key_file`                   | `LIPPYCAT_HUNTER_TLS_KEY_FILE`                   | `""`                            |
| `--tls-ca`                        | `hunter.tls.ca_file`                    | `LIPPYCAT_HUNTER_TLS_CA_FILE`                    | `""`                            |
| `--forward-mode`                  | `hunter.forward_mode`                   | `LIPPYCAT_HUNTER_FORWARD_MODE`                   | `packets`                       |
| `--event-delivery-profile`        | `hunter.events.delivery_profile`        | `LIPPYCAT_HUNTER_EVENTS_DELIVERY_PROFILE`        | `reliable`                      |
| `--event-spool-dir`               | `hunter.events.spool.dir`               | `LIPPYCAT_HUNTER_EVENTS_SPOOL_DIR`               | `/var/tmp/lippycat-event-spool` |
| `--event-spool-exhaustion-policy` | `hunter.events.spool.exhaustion_policy` | `LIPPYCAT_HUNTER_EVENTS_SPOOL_EXHAUSTION_POLICY` | `drop_oldest`                   |
| `--debug-listen`                  | `hunter.debug_listen`                   | `LIPPYCAT_HUNTER_DEBUG_LISTEN`                   | `""`                            |
| `--packet-delivery-profile`       | `hunter.packets.delivery_profile`       | `LIPPYCAT_HUNTER_PACKETS_DELIVERY_PROFILE`       | `best-effort`                   |
| `--packet-ack-scope`              | `hunter.packets.ack_scope`              | `LIPPYCAT_HUNTER_PACKETS_ACK_SCOPE`              | `""`                            |
| `--destination-access`            | `hunter.destination_access`             | `LIPPYCAT_HUNTER_DESTINATION_ACCESS`             | `enabled`                       |

Empty ID, BPF, TLS-path and debug-listen values clear lower-priority values; an empty ID then uses the hostname. Reliable event forwarding requires a nonempty event-spool directory.

Empty forwarding mode, event delivery profile, spool exhaustion policy and raw delivery profile select `packets`, `reliable`, `drop_oldest` and `best-effort` respectively. These names are case-insensitive; only event/raw delivery profiles also normalize hyphens to underscores. Values are not trimmed. Receipt scope accepts only empty, `receiver` or `central`, case-sensitively; empty becomes `receiver` in reliable raw mode.

The canonical ID is `hunter.id` with `--id` (`-I`) or `LIPPYCAT_HUNTER_ID`. The legacy file key `hunter.hunter_id` remains an alias; duplicate file definitions must agree in value and type, and conflicts fail file loading. Values still undergo string validation. There is no legacy environment alias. Deprecated `--hunter-id` remains a CLI alias when used alone; combining it with `--id` is rejected before debug startup, even if their values agree.

`--interface` accepts repeated flags and comma-separated values. `LIPPYCAT_HUNTER_INTERFACES` accepts one RFC 4180 CSV record; YAML accepts only a native list of strings, not a scalar or a mixed/null list. Existing comma-joined entries are split once across all sources. Names preserve exact spaces and order; there is no trimming, deduplication or inferred source. Each name must be nonempty, valid UTF-8, NUL-free and at most `4096` bytes. An explicit empty list is invalid. A supplied list replaces lower-priority lists and the omitted `["any"]` default; interface existence and capture-access failures remain activation errors.

The root `events`/`packets` and `hunter.events`/`hunter.packets` mappings remain file aliases only; they add no environment-variable names.

Hunter resolves `logs.include_http_headers` from `LIPPYCAT_LOGS_INCLUDE_HTTP_HEADERS`, YAML and the existing `false` default, accepting only native booleans or complete `true`/`false` strings. Explicit false overrides a lower-priority true value. The checked decision is shared by registration, retained event-session policy, analysis and packet forwarding; changing global settings after construction cannot enable enrichment for that run. Typed callers use `hunter.Config.IncludeHTTPHeaders`, which defaults to false.

### Common Boolean Settings

The nine common hunter switches below resolve an explicitly changed CLI flag first, then the exact documented environment variable, the selected YAML file, and the default. A bare boolean flag means `true`; an explicit value such as `--inventory=false` overrides lower-priority sources. Native YAML booleans and full `true`/`false` strings are accepted case-insensitively, including `TrUe`. Whitespace, numeric values, abbreviated forms, `on`/`off`, `null`, collections and empty strings are rejected when selected; an explicitly empty environment value is invalid. A valid higher-priority value can override an invalid lower-priority leaf. These rules apply to the listed hunter switches.

| CLI flag                      | YAML key                            | Environment variable                         | Default |
| ----------------------------- | ----------------------------------- | -------------------------------------------- | ------- |
| `--promisc` (`-p`)            | `promiscuous`                       | `LIPPYCAT_PROMISCUOUS`                       | `false` |
| `--esp-null`                  | `esp_null`                          | `LIPPYCAT_ESP_NULL`                          | `false` |
| `--esp-heuristic`             | `esp_heuristic`                     | `LIPPYCAT_ESP_HEURISTIC`                     | `false` |
| `--disk-buffer`               | `hunter.disk_buffer.enabled`        | `LIPPYCAT_HUNTER_DISK_BUFFER_ENABLED`        | `false` |
| `--event-fallback-to-packets` | `hunter.events.fallback_to_packets` | `LIPPYCAT_HUNTER_EVENTS_FALLBACK_TO_PACKETS` | `false` |
| `--debug-allow-non-loopback`  | `hunter.debug_allow_non_loopback`   | `LIPPYCAT_HUNTER_DEBUG_ALLOW_NON_LOOPBACK`   | `false` |
| `--dns-notices`               | `events.dns.notices`                | `LIPPYCAT_EVENTS_DNS_NOTICES`                | `false` |
| `--inventory`                 | `events.inventory.enabled`          | `LIPPYCAT_EVENTS_INVENTORY_ENABLED`          | `true`  |
| `--ssh-analysis`              | `events.ssh.enabled`                | `LIPPYCAT_EVENTS_SSH_ENABLED`                | `true`  |

The hunter reads `LIPPYCAT_PROMISCUOUS` and `LIPPYCAT_PCAP_BUFFER_SIZE` when resolving live capture settings. It ignores the unprefixed `PROMISCUOUS` and `PCAP_BUFFER_SIZE` variables, including when checking a file replay command for conflicting live options. Each live interface receives the buffer size selected at startup.

DNS notices retain a legacy fallback when the canonical CLI/environment/YAML setting is omitted: `dns.detect_tunneling` or `LIPPYCAT_DNS_DETECT_TUNNELING` still applies, or a nonempty `processor.tunneling_command` enables detection if the legacy setting is also absent. The selected legacy value uses the same strict boolean rules on every hunter profile. Explicit canonical `false` overrides the fallback, including a malformed legacy value. Dedicated DNS retains its existing enabled default; other profiles remain disabled when neither path enables detection. When the command supplies the fallback, its YAML value must be a string. An empty string uses the profile default.

The root `events` and `hunter.events` mappings remain YAML file aliases; they do not create additional environment names. Use the exact environment variable listed for each setting.

## Best Practices

1. **Always use TLS in production** - TLS is enabled by default, use mutual authentication for best security
2. **Set meaningful hunter IDs** - Use `--id` for easier monitoring
3. **Use BPF filters** - Reduce capture scope with `--filter` (e.g., "port 5060")
4. **Tune batch parameters** - Balance latency vs. throughput for your use case
5. **Monitor hunter health** - Use processor's monitoring API to track hunter status
6. **Use VoIP mode for targeted monitoring** - `hunt voip` reduces bandwidth by 90%+
7. **Test TLS setup** - Verify certificates work before deploying to production

## Troubleshooting

### Connection Issues

```bash
# Test connectivity without TLS
lc hunt --processor processor:55555 --insecure

# Verify TLS certificate
openssl s_client -connect processor:55555 -showcerts -CAfile ca.crt

# Check DNS resolution
ping processor.example.com
```

### Performance Issues

```bash
# Check if hunter is dropping packets
# (look for drop statistics in logs)

# Increase both input lanes automatically
lc hunt --processor processor:55555 --buffer-size 20000 --batch-queue-size 2000

# Or select a dedicated SIP priority capacity
lc hunt --processor processor:55555 --buffer-size 20000 --sip-buffer-size 8000

# Reduce batch timeout for lower latency
lc hunt --processor processor:55555 --batch-timeout 50
```

### VoIP Filter Not Working

```bash
# Verify filter subscription in logs
# Look for "Received filter update" messages

# Check processor has filters configured
# (see processor's filter file or management API)

# Test GPU backend
lc hunt --enable-voip-filter --gpu-backend cpu-simd  # Fallback to CPU
```

## See Also

- [cmd/process/CLAUDE.md](../process/CLAUDE.md) - Processor node configuration and filter management
- [docs/SECURITY.md](../../docs/SECURITY.md) - TLS/mTLS setup and certificate management
- [docs/DEPLOYMENT.md](../../docs/DEPLOYMENT.md) - Production deployment patterns
- [docs/PERFORMANCE.md](../../docs/PERFORMANCE.md) - Performance tuning guide

## RADIUS capture

The five RADIUS resource limits (`max_candidates`, `max_per_key`, `max_suppression_keys`, `candidate_bytes`, `total_bytes`) accept native integers or unsigned decimal text through their existing flags, `LIPPYCAT_RADIUS_*` environment variables and YAML keys. Quoted leading zeros remain decimal: `"010"` means ten. Signs, base prefixes, fractional values, booleans, nulls and overflow are rejected; existing positive bounds and the total-above-candidate relationship still apply. Hunter validates the complete RADIUS configuration before debug startup and uses that same checked candidate at runtime.

`lc hunt radius` observes visible UDP authentication and accounting on 1812/1813
and additional `--radius-port` ports. Shared `--radius-username`, `--radius-mac`,
`--radius-attribute`, and scoped `--radius-line-profile` / `--radius-line-id`
predicates use exact, conjunctive matching. Ordinary capture needs no LI build
or task. The shared `radius.*` YAML keys and `LIPPYCAT_RADIUS_*` environment
variables configure the same profiles and bounded transaction state.

For hunt and tap, explicit local BPF restrictions and remote BPF policy also constrain RADIUS capture; the RADIUS service-port predicate does not bypass either restriction. Include both request and response directions and every service port needed for transaction correlation in those restrictions. A BPF match controls capture admission and never establishes subscriber identity or grants application selection.

Dedicated RADIUS event forwarding uses the configured UDP ports, complete-group selection and bounded request association. When local RADIUS criteria are configured, an event requires a complete match to the local group or a separate managed RADIUS group. A uniquely associated response can inherit a current request match.

Reliable event spools bind this selection profile and its configuration. The new profile preserves and refuses pending records from the previous event analysis profile. Use a new spool directory to start the new profile. Review pending records before any replay using the old configuration.

See the [RADIUS operator guide](../../docs/RADIUS.md) for flag defaults, supported
messages, MAC and line mapping rules, mirrored BRAS/BNG deployment, counters and
local tap and direct mutual-TLS hunt/process POI setup. Synthetic distributed
release verification has passed with upgraded peers; external operator and MDF
acceptance remain pending. Relays preserve ordinary outputs but cannot authorize X2.

## Opt-in VoIP eBPF media admission

**Upgrade behavior:** VoIP hunters now receive their application filters when
eBPF is disabled. An earlier interface mismatch could leave a hunter selecting
calls broadly despite distributed identity or IP filters. The repaired path
applies those filters and the empty-filter policy. **`--no-filter-policy` defaults
to `deny`: an empty applicable filter set forwards no calls.** Upgrading can
therefore reduce forwarded traffic. For intentional broad selection, use an empty
applicable filter set with `--no-filter-policy allow`; `allow` does not override installed filters or
explicit capture predicates. See the next-release [changelog](../../CHANGELOG.md).

`voip --rtp-ebpf` enables Linux socket-level admission for media belonging to
selected calls. It is off by default and retains libpcap capture. Use
`--rtp-ebpf-mode=shadow` for bounded diagnostics and
`--rtp-ebpf-failure-policy=closed` to change the default scoped runtime fail-open
behavior. Mode/policy flags alone do not enable it. Pre-match RTP is not retained.

VoIP RTP admission settings under `hunter.voip.rtp_ebpf` and `tap.voip.rtp_ebpf` are checked before debug listeners, stores or kernel setup, even when admission is disabled. Booleans accept only true/false; counts require positive integers or unsigned decimal text, and `shadow_sample_every` must fit uint32. Durations accept positive duration strings or integer nanoseconds. Nulls, fractional counts, overflow and invalid mode/policy names fail. Changed flags override the corresponding lower-priority leaf, including explicit false. Startup uses the checked, detached candidate. Existing defaults, enabled-session representation limits and interface-domain rules remain unchanged; mode or policy alone never enables admission.

IP/CIDR selectors can select eligible media independently of a selected call,
including alongside SIP-identity filters, with eBPF enabled or disabled. Explicit
packet predicates and userspace output checks still apply.

`--rtp-ebpf-shadow-sample-every=N` (default `1`, positive) samples approximately
one in N frame identities using the same eligibility rule in the kernel and
userspace; identical copies share eligibility and every eligible copy is counted.
The option does not enable admission. Sampled outcomes remain incomplete
when frame, ownership, revision, or publication evidence is missing or ambiguous;
counts do not prove parity for all traffic. Loss categories remain separate.

**Shadow sizing warning:** the default 1024 identities with sampling interval `1`
and roughly 60–61-second retention leave little room for distinct eligible
background frames. About 17 identities per second follows from capacity divided
by retention before burst headroom; it is a storage-sizing observation, not a
supported packet rate. Consider sampling first as identity volume grows. Larger
capacity increases memory and mutex-held maintenance scans, during which eligible
`TryLock` misses remain evidence loss. See the guide for separate storage costs.

Endpoint retirement uses the configured `PCAPGracePeriod`, with the existing
five-second fallback for nonpositive values. Hunter has no `--pcap-grace-period`
flag. Retired proof has a separate bounded pool shared across observation domains,
configured under `hunter.voip.rtp_ebpf` with `replay_window` (default `2m`),
`replay_guard_capacity` (`10000`) and `replay_guard_bytes` (`2097152`). Unrecordable
retirements cause temporary domain-wide uncertainty until the last failure plus
the window; sustained overload may extend it. Expiry does not protect against
arbitrary old captures with identical unbound wire identities.

See [VoIP eBPF admission](../../docs/VOIP_EBPF_ADMISSION.md) for explicit filter
semantics, platform/privilege requirements, observation domains, configuration,
failure states and verification status.

## Independent SIP forwarding and processor-selected media

VoIP selection uses the shared learned-rule engine for bounded bindings, expiry,
source scope and installation. SIP interpretation and RTP/RTCP qualification stay
in the VoIP adapter, the only production adapter. Existing configuration stays
valid; there is no public generic-rule syntax or RADIUS subscriber-rule adapter.
New peers prefer generic control, with exact legacy VoIP compatibility for
explicitly unsupported peers. Typed packet evidence is negotiated separately:
upgrade receivers and every relay before producers, and check effective
installation rather than treating a kernel endpoint hit as capture authority.
See [control and evidence compatibility](../../docs/DISTRIBUTED_MEDIA.md#control-compatibility-and-packet-evidence).

`hunt voip` accepts `--signalling-policy matched|all|none` and
`--media-policy local|processor`. Defaults remain `matched` and `local`.
Use `all` explicitly when eligible candidate SIP must reach a processor that
keeps identity filters local; existing capture restrictions still apply.
Processor-selected media requires current temporary rules, explicit source/domain
mapping and verified mutual TLS with the configured processor identity.

Configure policies under `hunter.voip`, the independent interface map under
`hunter.voip.interface_domains`, and subscription limits under
`hunter.voip.media_rules`. Existing eBPF domain maps must agree. Reconnection does
not extend expired rules, and unsupported peers do not authorize remote media.
See [distributed media selection](../../docs/DISTRIBUTED_MEDIA.md) for complete
processor/hunter configurations, expiry, buffering and duplicate coverage.

The 13 shared media-rule settings are type-checked before startup, including
disabled configurations. Existing zero defaults remain; malformed values and
subscription-channel allocation overflow are rejected before resource acquisition.
See the [configuration reference](../../docs/manual/src/appendices/config-reference.md#learned-rule-configuration-compatibility)
for accepted types and the separate publisher settings.

For LI-owned central task selection, use `signalling_policy: none` with
`media_policy: processor` when trusted tap-local capture supplies initial SIP.
The hunter receives separate scoped `MEDIA` grants and exact signed media rules,
without private task patterns or selector digests. Both authorities, their
source/domain scope and deadlines must validate; neither an opaque ID nor a
kernel endpoint match permits capture by itself. LI-owned capture requires
verified mTLS, encrypted policy/raw stores and reliable raw forwarding, and
rejects `signalling_policy: all`. Upgrade peers for signed-policy version 2 before
enabling this profile; unsupported peers fail without pattern-distribution fallback.
See [central LI task selection](../../docs/DISTRIBUTED_MEDIA.md#li-central-task-selection).

## SMS-over-IMS

VoIP hunters decode GSM7/UCS2 SMS and join multipart messages for remote display.
Optional `--sms-keywords "urgent,maintenance"` or `--sms-keywords-file keywords.txt`
adds case-insensitive literal matching to existing capture selection. Empty
keywords disable filtering. Complete multipart text is matched across segment
boundaries; selected contributing packets are retained until that decision.
Ordinary calls and RTP keep their existing policies. Configuration and resource
limits live under `hunter.voip.sms`; see [SMS-over-IMS](../../docs/SMS_OVER_IMS.md).

With SMS keyword filtering and ordinary local packet selection, `hunt voip` rechecks every required contributor to a multipart match at packet batch seal. Best-effort delivery checks the group again before sending, including after disk overflow replay. A required contributor must still be selected for a packet product to pass either check. Related SIP responses and RP reports that use a cached keyword decision must pass the same contributor checks within the original assembly lifetime.

All eight SMS settings are validated before debug listeners, stores or capture setup, even when keyword filtering is disabled. Counts require positive integers, lifetime requires duration text, and keyword values are not coerced. Keyword files are read once during preflight; startup consumes the checked values. See the linked configuration reference for accepted types and explicit empty overrides.

### DNS security notice authority

`--dns-notices` enables bounded canonical DNS tunneling findings. With packet
forwarding, the processor owns detection; with `--forward-mode=events`, the hunter
owns detection and forwards the typed notice with its original identity. Enabled
notice requirements participate in negotiation; an older processor needs an
explicitly allowed packet fallback. Hunters do not execute notice command hooks.
The receiving processor can write the opt-in `notice.log` stream and serve
scope-qualified, authorized TUI events. See the
[DNS notice guide](../../docs/manual/src/part5-advanced/dns.md#structured-dns-security-notices)
for threshold/debounce, capture-time state bounds and sensitive evidence rules.

### Pending event-loss status

Hunter status includes `stats.event_loss_status` when supported. `lc show hunter` returns the nested JSON, and remote TUI statistics show pending event-loss observations. Dispatcher refusals before and after identity allocation are separate from loss metadata. Volatile local pending loss, spool-pending loss and retained carrier observations remain separate populations; each kind reports count-only observations, exact event cardinality and range units. They can overlap and must not be summed as unique lost events.

Collector and dispatcher epochs identify independent measurement lifetimes. Missing telemetry or an unsupported version is unavailable; a supported report with no producer or dispatcher identifies an absent owner. A health-only heartbeat preserves the last observation, while a new registration or a stats-bearing legacy report clears it. Spool durability describes the sender’s actual storage, independently of the processor’s `memory-only` ingress profile. Terminal, sequence-exhaustion, overflow, closed, uncertainty, checkpoint and capacity flags qualify the counts. Saturated counts are lower bounds; closed snapshots describe last held metadata. Status reads never flush, expire or advance custody and do not establish freshness after disconnection.

`producer.delivery` separates event transport observations from loss metadata. Version 1 and a nonempty `counter_epoch` identify one client lifetime across stream replacement; restart or a new client starts fresh counters. `batch_send_attempts` and `event_product_send_attempts` count actual send calls, including failures. Repeat counters classify the same highest attempted batch sequence; older attempts are unclassified rather than reconstructed from retained history. `acknowledged_batches` and `acknowledged_event_products` count actual retained records and events retired by committed ordinary ACKs. Independent loss-report attempts and successes remain separate and retire no ordinary custody.

`ack_controls` counts accepted scoped cumulative ACK observations. `duplicate_ack_controls` means the same cumulative sequence as the preceding accepted ACK within this client; it does not mean a repeated signed receipt. `nonadvancing_ack_controls` counts observations with no actual record retirement and overlaps duplicates. Do not add these counters together or infer unique delivery, packet totals, rates, health or flow control from them. Counter saturation is sticky and makes affected values lower bounds; its epoch and overflow remain independent of loss metadata.

Spool `retention_version: 1`, `available: true` and `retention_available: true` qualify `logical_record_bytes`, `physical_record_bytes` and `pending_records`. An uncertain staged record set is unavailable even when older loss metadata remains readable. Physical bytes cover retained and cleanup-pending record storage, excluding manifest, journal and lock files; they must not be added to logical or pending-loss metadata bytes. Interpret `oldest_age_ns` only when `oldest_age_state` is `known`, including measured zero. `empty` describes records rather than pending loss metadata; `restored_unknown` means recovered records lack a local elapsed-time origin, and `unavailable` means age cannot be established. Live age uses elapsed time independently of wall-clock retention rules. Older or unsupported versions are unavailable. These passive fields reach processor status, topology, CLI JSON and source-scoped remote Nodes/Statistics without expiring or acknowledging work.
