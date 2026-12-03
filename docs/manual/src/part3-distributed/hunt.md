# Edge Capture with `lc hunt` {#edge-capture-with-lc-hunt}

Hunters are lightweight capture agents that run at the network edge. If you've used `lc sniff` ([Chapter 4](../part2-local-capture/sniff.md)), you already know most of what you need — hunting is sniffing that forwards to a processor instead of writing locally.

## From Sniff to Hunt {#from-sniff-to-hunt}

If you already know `lc sniff`, you will quickly find your way around `lc hunt` too. Compare:

What you learned with `sniff`:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 --sip-user alicent -w calls.pcap
```

The distributed equivalent starts by creating a filter:

<!-- i18n:skip -->

```bash
lc set filter -P central:55555 --tls-ca ca.crt \
  --type sip_user --pattern alicent
```

Then start the hunter:

<!-- i18n:skip -->

```bash
sudo lc hunt voip -i eth0 --processor central:55555 --tls-ca ca.crt
```

Most capture flags (`-i`, `-f`, `--sip-port`, `--rtp-port-range`) carry over. What changes is filtering and output: VoIP call filters are managed centrally on the processor with `lc set filter`, and `--processor` sends matching packets to that processor. The processor handles PCAP writing, TUI serving, and analysis (see [Chapter 8](process.md)).

### What Stays the Same {#what-stays-the-same}

| Flag               | Sniff                           | Hunt                            | Same? |
| ------------------ | ------------------------------- | ------------------------------- | ----- |
| `-i, --interface`  | Network interface(s)            | Network interface(s)            | Yes   |
| `-f, --filter`     | BPF filter                      | BPF filter                      | Yes   |
| `-p, --promisc`    | Promiscuous mode                | Promiscuous mode                | Yes   |
| `--esp-null`       | ESP-NULL decapsulation          | ESP-NULL decapsulation          | Yes   |
| `--esp-heuristic`  | ESP-NULL detection by content   | ESP-NULL detection by content   | Yes   |
| `--esp-icv-size`   | ESP ICV size                    | ESP ICV size                    | Yes   |
| `--sip-user`       | Local SIP-user filter           | Processor-managed filter        | No    |
| `--sip-port`       | SIP port restriction (VoIP)     | SIP port restriction (VoIP)     | Yes   |
| `--rtp-port-range` | RTP port range (VoIP)           | RTP port range (VoIP)           | Yes   |
| `--gpu-backend`    | GPU acceleration in CUDA builds | GPU acceleration in CUDA builds | Yes   |

All hunter commands resolve ESP ICV size from an explicit `--esp-icv-size`, then `LIPPYCAT_ESP_ICV_SIZE`, then YAML `esp_icv_size`, then `-1` (automatic). Supported byte counts are `-1`, `0`, `8`, `12` and `16`; zero explicitly selects no ICV bytes. CLI, environment and quoted YAML values use signed decimal integers without whitespace, prefixes or fractional notation; native YAML values must be integers. Empty, null, wrongly typed, overflowing and unsupported values fail before debug listeners, capture or stores, even when ESP normalization is disabled. A valid higher-priority value may override an invalid lower-priority value. The unprefixed `ESP_ICV_SIZE` environment variable is not an alias. Other capture commands retain their existing ESP parsing.

Hunter startup diagnostics report the configured ESP mode (`disabled`, `explicit-null` or `content-heuristic`), the configured ICV byte count and automatic or fixed ICV policy. They describe the owned configuration, not observed decoding success, encryption or integrity authentication. Embedded hunters without an owned ESP candidate report unavailable settings instead of reading global configuration again.

ESP normalization reuses heuristic confirmation only within the same observation source, ordered VLAN/VXLAN/ESP path, directed IP endpoints and SPI. IPv6 continuation context also requires the matching fragment ID; a continuation without that context stays opaque. Matching SPI or fragment IDs from another source, tunnel or endpoint do not transfer interpretation state. These checks isolate local decoding state and do not authenticate encrypted traffic.

ESP-NULL capture remembers a confirmed inner protocol for five minutes and IPv6 fragment continuation context for 30 seconds. At either deadline a continuation needs fresh evidence to decode. Live capture measures elapsed time within the capture generation. File replay ages these entries only when the capture timeline advances. Both kinds of context share 4,096 entries across the live interfaces or files in one pass. Live capture logs when the limit is reached and declines new context while the table is full. File replay stops at the record that would exceed the limit.

### What's New {#whats-new}

| Flag                                  | Purpose                                                                        |
| ------------------------------------- | ------------------------------------------------------------------------------ |
| `-P, --processor`                     | Single processor address; use this or `--processors`                           |
| `-I, --id`                            | Hunter identifier (default: hostname)                                          |
| `-b, --buffer-size`                   | Packet buffer size (default: 10000)                                            |
| `--sip-buffer-size`                   | SIP priority-lane size (default: 0, automatically matches `--buffer-size`)     |
| `--batch-size`                        | Packets per gRPC batch (default: 64)                                           |
| `--batch-timeout`                     | Batch send timeout in ms (default: 100)                                        |
| `--batch-queue-size`                  | Batch queue capacity (default: 1000; 0 = automatic 1000)                       |
| `--api-key`                           | Optional processor API key; requires TLS                                       |
| `--tls-cert`, `--tls-key`, `--tls-ca` | TLS certificates                                                               |
| `--insecure`                          | Disable TLS (testing only)                                                     |
| `--disk-buffer`                       | Enable disk overflow buffer                                                    |
| `--no-filter-policy`                  | Whether to forward all or no packets when no filters exist (`deny` by default) |
| `--debug-listen`                      | Optional pprof listener for diagnostics                                        |

Hunters report capture startup success only after every configured source has opened and installed its BPF filter. If any source or filter fails, startup stops locally and closes the entire generation before returning an error; no packets from that partial generation enter forwarding buffers. Source and operation remain visible in diagnostics, while sensitive backend and filter text stays redacted.

Hunter policy updates preflight the composed BPF expression, including local restrictions and transport exclusions, before changing application selectors or accepting an applicable signed revision durably. Confirmed source link types are checked when available. Candidates rejected by preflight preserve the installed policy and can be corrected and retried. Verified LI authority withdrawal still revokes capture even when the withdrawn rules cannot be compiled.

While a hunter’s live capture generation is running, policy preflight compiles on its existing source handles using their actual framing, snapshot length and device context. It opens no additional receivers, reads no packets and changes no installed filters or capture identity. An unavailable or expired active compiler rejects the update instead of falling back to a provisional check.

Before a hunter’s live capture starts or after its generation has fully stopped, ordinary preflight uses each configured device’s IPv4 netmask and local name resolution without opening receiving handles. Reported netmask or name-resolution failures are rejected before policy publication. Live-only BPF extensions remain deferred to actual installation; this indeterminate result can also hide a malformed suffix. Custom capture providers and configurations without device names retain context-dependent deferral to actual installation; such a diagnostic can hide another syntax error and does not prove validity. Before actual link types are known, preflight uses a provisional link-type catalog. File preflight checks initial capture headers and retains an internally read first PCAPNG record for later delivery; it does not publish or skip that record. Later PCAPNG interfaces are checked when encountered. Actual source installation remains authoritative, and these checks do not provide complete atomic rollback across application and capture installation.

Hunters retain a live source's interface index when the capture backend provides it. Missing indices remain unknown; no index is inferred from interface names or inner tunnel packets.

A processor registration response may omit its assigned hunter ID for legacy compatibility. A nonempty assigned ID must match the configured hunter ID; a mismatch stops setup before policy publication or connection readiness.

Use `--id` (`-I`) for hunter identity and `--interface` (`-i`) for capture sources. Deprecated `--hunter-id` still works alone, but cannot be combined with `--id`. See [Hunter Strings and Interfaces](../appendices/config-reference.md#hunter-strings-and-interfaces) for exact environment names, source precedence, empty-value behavior and interface-list syntax.

Common hunter switches, including promiscuous capture, ESP handling, legacy disk overflow, event fallback, debug binding and shared analysis toggles, use strict boolean values and preserve explicit `false` overrides. See [Hunter Boolean Settings](../appendices/config-reference.md#hunter-boolean-settings) for the nine switches, their exact environment names, defaults and precedence.

### Capture Selection and Snaplen {#capture-selection-and-snaplen}

Capture selection defaults to `deny` for every hunter protocol and for the shared application-filter library. With no enabled filter applicable to this exact hunter ID, no packets are selected. Intentional broad capture requires `--no-filter-policy allow`, `LIPPYCAT_HUNTER_NO_FILTER_POLICY=allow`, or YAML `hunter.no_filter_policy: allow`; explicit flags override environment, YAML, then the default. Only exact lowercase `allow` and `deny` are accepted. This setting does not override active selectors, protocol/BPF restrictions or transport exclusions.

Configuring `--no-filter-policy allow` does not initialize capture authority. A fresh matcher selects nothing until a complete policy is accepted during ordinary processor registration or the initial subscription, or a verified shared snapshot is installed. A published empty policy is different from an unavailable policy: only an initialized empty policy can intentionally select broad traffic with `allow`; `deny` remains blocked. An active policy for another protocol, including HTTP-only selectors, is not an empty policy for this purpose. Failed initial validation or capture installation leaves policy unavailable.

Reliable packet capture during disconnection requires a previously initialized policy; configuring `allow` alone cannot start disconnected production. Already accepted durable output can still replay when its receiver is ready.

Replacement application matchers are constructed separately from live CPU and GPU state. A failed preparation leaves the active selectors and their existing selection lifetimes intact. Publication checks that the prepared policy still matches its original baseline and consumes it once. This preparation does not provide complete rollback if a later capture installation or producer transition fails.

When an initialized live hunter policy change requires capture replacement, the old capture sources are closed and joined before the new application and manager policy is published. Replacement receiving handles open afterward. A later source, producer or cleanup failure retains the published policy and blocks packet admission; the running hunter terminates safely rather than continuing under the previous authority. Owner reconciliation of the same policy preserves its published selection lifetimes. This does not provide complete rollback across capture, producers and durable storage, or cover initial ordinary startup as one transaction.

Signed policy acceptance commits the desired revision durably before installation. An installation failure can therefore leave a committed revision unavailable for capture even before application publication. The same valid signed revision may retry installation without extending its authorization deadline. An LI-owned hunter restart still requires a fresh authority revision. Expiry, authority withdrawal and storage faults still block capture; a successful durable commit is not an installation receipt.

Filter targets use exact hunter IDs; disabled filters and rules targeted elsewhere do not contribute to selection or active counts. Conflicting duplicate IDs are rejected before definition publication. Advertised filter types reflect implemented capture matchers: uncompiled HTTP selectors, `CALL_ID` and `CODEC` are omitted, and an unsupported selector in active applicable policy is rejected. A BPF-only policy restricts capture but does not grant application-level selection. Direct IP matches retain their filter IDs alongside other matches.

`--snaplen` sets captured bytes per packet for hunt and tap (default: `262144`; accepted range: `1..1048576`). Hunter configuration uses `hunter.capture.snaplen` or `LIPPYCAT_HUNTER_CAPTURE_SNAPLEN`; tap uses `tap.capture.snaplen` or `LIPPYCAT_TAP_CAPTURE_SNAPLEN`. Explicit flags override the documented environment variable, YAML, then the default. CLI, environment and quoted YAML counts require decimal digits without signs or whitespace; native YAML values must be integers. Zero, fractions, units and overflow are rejected. Startup reports requested and effective snaplen for each source. Unsupported requests or backend clamping fail startup and close the capture generation.

Programmatic capture options retain `0` as omission, preserving the backend or file-header default. Shared sniff/watch live capture keeps its existing `65535` default when no snaplen is requested. PCAP output headers accommodate the format's unsigned 32-bit record capacity; writers preserve packet bytes and captured/original lengths, and reject invalid or unrepresentable records before writing. An explicit writer `Config.Snaplen` remains a smaller enforced output bound; output never silently truncates a record to fit it.

New PCAP files preserve nanosecond capture timestamps. Existing files are not rewritten.

### Ordered File Input {#ordered-file-input}

During file replay, the SIP priority queue uses the greatest observation time reached in the current pass. A record excluded by BPF still advances that time. A later packet with an earlier timestamp cannot extend an expired SIP priority entry. Its original capture timestamp stays available for output.

Repeat `--read-file PATH` to select ordered file input, or set `hunter.offline.files` to a YAML list. Each flag argument is a literal path: commas are part of the filename, not separators. A selected list replaces lower-priority lists and preserves duplicates.

`LIPPYCAT_HUNTER_OFFLINE_FILES` accepts one CSV record; quote paths containing commas. Explicit flags override this environment variable, then YAML. For example, the YAML list `files: ["one.pcap", "segment,2.pcapng.gz", "one.pcap"]` reads the first file twice.

Up to the configured number of file arguments (default `1024`) are read sequentially in the supplied order on each pass, including repeated paths; timestamps do not reorder records. Supported PCAP, PCAPNG and gzip inputs use bounded readers and cancellable backpressure. By default, one unpaced pass runs without live-capture privileges.

Use `--replay-count N` for exactly `N` complete passes over the selected file list, including the first pass. The default is `1`; file input is required. Counts must be integers from `1` to `4294967295`. CLI and environment values use unsigned decimal digits without whitespace or units; YAML requires an integer or the same decimal string. Configuration uses `hunter.offline.repeat_count` or `LIPPYCAT_HUNTER_OFFLINE_REPEAT_COUNT`; explicit flags override environment, YAML and the default.

Before another pass starts, accepted packets and native protocol output settle through the selected local or receiver custody boundary. Inputs are revalidated, capture analysis and replay clocks start fresh, and configured pacing restarts from the new pass. Cumulative counters, current filters and authorization deadlines remain run-owned: repetition neither renews authority nor rewrites original timestamps. A source failure drains the accepted prefix and ends the run; a settlement failure prevents the next pass. Only the final pass publishes final completion status.

Each reliable raw hunter pass uses a fresh capture epoch and producer session on the same authenticated registration. Exact file provenance requires sender checkpoint version 3 or later and receiver custody version 2 or later, prepared durably before file data or readiness. Existing legacy records keep their original meaning. Older binaries reject these prepared stores; preserve the complete directories and recover with a compatible binary rather than editing versions or identity files. Existing version-2 epoch-rotation spools remain readable by current binaries.

PCAPNG inputs may mix section byte orders and interface link types, timestamp resolutions and offsets. Section-local interface IDs and original packet times remain distinct. Within one input operation or pass, concurrently open readers share the configured active-interface limit (default `4096`); each section also stays within that limit. IPv4/IPv6 fragment owners stay isolated by section and interface while sharing the existing reassembly limits. Gzip inputs have the same bounds.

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

With SMS keyword filtering and ordinary local packet selection, `hunt voip` rechecks every required contributor to a multipart match at packet batch seal. Best-effort delivery checks the group again before sending, including after disk overflow replay. A required contributor must still be selected for a packet product to pass either check. Related SIP responses and RP reports that use a cached keyword decision must pass the same contributor checks within the original assembly lifetime.

`lc hunt voip --preserve-tcp-originals` sends eligible original Ethernet TCP records in finite best-effort file replay over verified mutual TLS, directly or through compatible packet relays. The flag overrides `LIPPYCAT_HUNTER_VOIP_PRESERVE_TCP_ORIGINALS`, then YAML `hunter.voip.preserve_tcp_originals`. The default is `false`. On each processor receiving from a relay, list the originating hunter ID under the immediate relay ID in `processor.relay_origins`. Every hop must confirm the TCP originals profile before replay starts. The hunter sends original records only for independently selected SIP messages. The terminal processor verifies that the complete records reconstruct one message, analyzes it once and writes the original bytes, lengths and timestamps to unified and per-call PCAP in capture order. Coalesced, truncated or inherited-only messages that still pass selection use synthesized SIP packets. The profile requires local media selection and ordinary packet forwarding, with learned capture, lawful interception and fragment preservation disabled.

Reliable file replay with `--preserve-tcp-originals` supports direct custody and central custody through compatible packet relays. For a relayed route, set `--packet-ack-scope=central`, pin the terminal processor’s receipt certificate, and list the hunter ID under the immediate relay ID in `processor.relay_origins` at each receiving processor. The hunter and terminal prepare their stores for the TCP profile. The hunter confirms the profile and verifies the terminal’s signed readiness before replay, then retains pending records until it verifies their custody receipts. The terminal joins output before signing session retirement. A prepared spool requires the same profile when it reconnects, including when the capture option is omitted. Older binaries cannot reopen a store prepared for this profile.

For finite TCP SIP packet replay, structured connection summaries at the receiving processor use physical packet counts, IP and TCP payload bytes, and capture times from complete original TCP records and verified IPv4 or IPv6 fragment groups. The packet stream still accepts one logical SIP product. Replay observation progress includes any later segment or fragment filling an earlier TCP gap. The message keeps the capture time of its final TCP byte.

Use `lc hunt voip --preserve-fragmented-tcp-originals` for Ethernet file replay or live capture over verified mutual TLS. The flag overrides `LIPPYCAT_HUNTER_VOIP_PRESERVE_FRAGMENTED_TCP_ORIGINALS`, then YAML `hunter.voip.preserve_fragmented_tcp_originals`. The default is `false`. The receiver verifies the original IPv4 or IPv6 fragments behind each reconstructed TCP segment before writing them alongside unfragmented contributors. Both best-effort capture modes support compatible packet relays. Each receiving processor must authorize the original hunter under the immediate relay ID in `processor.relay_origins`. Every hop confirms the matching profile before input begins. Live capture requires supported named Ethernet interfaces with kernel filtering. All contributing fragments must pass the capture filter. This option conflicts with `--preserve-fragment-originals`.

For reliable file replay with `--preserve-fragmented-tcp-originals`, configure the terminal custody destination and pin its receipt certificate. Through compatible packet relays, use `--packet-ack-scope=central` and authorize the originating hunter at every receiving processor. Use a separate spool from any spool already prepared for the version 1 TCP originals profile. The hunter prepares and retains the exact version 2 profile and verifies the terminal’s signed readiness before replay. A reopened version 2 spool still selects its prepared profile when the flag is omitted. The terminal processor can retain both versions and confirms retirement after joining accepted output.

For reliable live capture, pin the receipt certificate of the processor that stores the packets. Through compatible packet relays, use `--packet-ack-scope=central` and authorize the originating hunter at every receiving processor. Use a separate spool from a prepared version 1 TCP originals spool. A reopened version 2 spool selects the prepared profile even when the flag is omitted. The hunter verifies signed version 2 readiness before opening the capture interface. The terminal processor can recover pending groups and retains both versions.

For live capture, `--preserve-tcp-originals` requires supported named Ethernet interfaces and verified mutual TLS. A compatible processor can receive the stream directly or through compatible packet relays. On each processor receiving from a relay, list the hunter ID under the immediate relay ID in `processor.relay_origins`. Every hop confirms the live profile before the hunter activates capture. All contributors must come from the same capture handle and a filter publication that is still current when the hunter sends a best-effort batch or durably stores a reliable batch. The live profile supports memory-only best-effort delivery and reliable packet delivery.

A receiver with structured connection analysis uses complete live TCP SIP originals, including verified IPv4 and IPv6 fragment groups, for physical packet counts, IP and TCP payload bytes, and capture times. The packet stream still accepts one logical SIP product. Each connection summary keeps the verified capture epoch and handle.

For reliable live delivery, configure the packet spool and pin the receiving processor’s receipt certificate. With relays, use `--packet-ack-scope=central` and pin the terminal processor’s receipt certificate. The hunter waits for signed readiness before opening capture and preserves each accepted record group until its terminal custody receipt is verified. A prepared spool requires the same live profile when it reconnects, including when the capture option is omitted. Retained groups keep their original capture time and identity after a restart. Legacy disk overflow cannot be used with this profile.

For finite file replay in packet mode, `lc hunt voip --preserve-fragment-originals` sends the original IPv4 and IPv6 fragments of a selected datagram to a compatible processor over verified mutual TLS. The flag overrides `LIPPYCAT_HUNTER_VOIP_PRESERVE_FRAGMENT_ORIGINALS`, then YAML `hunter.voip.preserve_fragment_originals`. The default is `false`. The processor verifies reconstruction before accepting one logical packet and writes each original record to PCAP in its arrival order within the datagram. The hunter requires confirmation from each destination before handing off packets.

The option covers IP reassembly that yields UDP or TCP under an independent selection. Groups selected solely through inherited media or learned capture evidence fail explicitly. The complete gRPC message, including any relay envelope, must fit the `10 MiB` limit. Event forwarding and monitoring subscriptions reject transport of the original fragment records as a group. Capture filters must admit all contributing IP fragments for reconstruction to complete.

Best-effort file replay supports a direct processor connection or compatible packet relays. Before replay starts, the route confirms original packet views, exact file provenance and the requested fragment profile. Each relay binds the pass to the upstream registration that accepted its open. If one of those registrations is lost or replaced, the hunter reports incomplete delivery for the pass. [Configure authenticated packet relays](processor-failover.md#authenticate-relay-origins).

The hunter deliberately closes the send side to finish a best-effort pass. The relays pass that close to the terminal processor, which confirms completion after analysis and configured output for the accepted packets finish. Best-effort delivery keeps replay state in memory. Durable packet spools and signed custody receipts apply to reliable delivery.

The hunter and processor can negotiate one VXLAN extraction after outer IP reassembly. Selection uses the inner Ethernet packet. The processor verifies the recipe and writes the original outer records. For best-effort replay, a destination with base fragment support can receive plain groups. A batch that requires the VXLAN recipe fails explicitly when the stream lacks recipe support.

A surviving direct match keeps the physical group and all its direct IDs. The hunter drops inherited IDs and associated RTP call annotations from that group. In best-effort replay, if an inherited-only group is refused, the processor finishes writing the accepted prefix before the hunter reports incomplete delivery.

With `--packet-delivery-profile reliable`, the terminal processor needs durable custody for the configured destination. Use `--packet-ack-scope central` to send through packet relays. Each receiving processor authenticates its immediate peer with verified mutual TLS. At each hop that receives from a relay, [configure `processor.relay_origins`](processor-failover.md#authenticate-relay-origins) to allow that relay to carry the original hunter ID.

Each hop must confirm `fragment_originals_version: 1` and `fragment_view_recipe_version: 1` at registration and stream readiness before the hunter activates the file source. The terminal processor verifies each group and signs the custody receipt. An incompatible route leaves pending records in the origin spool. Reliable fragment replay is unavailable for learned capture and lawful interception (LI) handover.

The hunter prepares spool format 5 and the processor prepares custody format 4. Earlier records, including derived records without fragment groups, keep their original bytes and receipt digests. Once prepared, the spool requires a compatible destination even when the flag is omitted. Keep the complete store directories for recovery with compatible binaries.

Compatible remote monitors negotiate the file profile and retain physical file facts alongside the displayed analysis time. Replayed file progress cannot expire live monitoring state. Classic-PCAP exports preserve representable physical originals and truncation lengths; missing physical timestamps, representative derived products and dates outside that format’s range fail explicitly instead of becoming apparently original packets. Packet-view recipes preserve the physical bytes while selecting the decoded analysis view. Legacy packets keep their existing interpretation.

Hunter and tap application filtering and edge DNS tunneling analysis own their retention clocks for the capture lifetime. Live capture uses monotonic current time; file input advances a capture-time high-water clock in processing order, including prior filtered records and the final valid observation at EOF. Backward timestamps cannot revive expired evidence, and replay starts no wall-clock cleanup worker for these owners. Reconnect retains capture state. Original packet timestamps and authorization expiry remain separate. Other protocol retention owners and processor enrichment are governed by their own policies.

During live capture, native DNS, TLS, HTTP, mail and VoIP processing use the hunter’s elapsed time to age retained state. A delayed packet keeps its capture timestamp. Idle DNS event correlation uses elapsed time between observations even when no new packet arrives. Each file replay pass advances from the timestamps in its input.

During live capture, a completed SMTP message event carries the capture timestamp of the message’s final byte. A hardware timestamp jump on another flow cannot expire the partial message. The configured TCP idle timeout still applies if no more bytes arrive.

For locally captured TCP, UDP, ICMPv4 and ICMPv6, connection summaries and flow UIDs use the source’s elapsed time for idle expiry. A hardware timestamp jump on another flow cannot split the connection or rotate its UID. Summary timestamps and durations still come from the captured packets. Transported packets and file replay use their own timelines.

For local live DNS events, elapsed time controls how long a query can match a response and when a tunneling notice can repeat. Event timestamps and DNS round-trip times come from packet capture timestamps. Transported traffic and replay advance their own clocks. A live hunter event spool with DNS correlation or tunneling notices enabled must drain data from the earlier analysis policy before starting a new session.

During file replay, an accepted DNS query starts its response window at the furthest capture time the pass has reached. The same clock governs how long a reused transaction ID remains ambiguous. An ambiguous response has no measured RTT. A uniquely matched response uses the original query and response timestamps to calculate RTT.

In live hunter and tap event analysis, the local capture clock controls how long a DHCP or NTP request can match a reply and when the same host or service can appear in inventory again. A reply timestamped before its request cannot establish a match. At the configured deadline the association expires. Events retain the physical capture times. Packets received from another node and packets read from a file advance separate clocks.

Before upgrading a hunter with pending spooled events, drain the spool with the previous build and configuration for every file replay profile. For live capture, drain it when ESP normalization or inventory is enabled, or when the event analysis profile can process DHCP/NTP datagrams. The hunter refuses to resume pending events under a different analysis policy. After the spool drains, the new build can start a fresh producer session. This applies to reliable and memory-only event delivery when a spool is in use.

File input suppresses omitted live interface, snaplen and promiscuous-mode defaults. Explicit live settings conflict with files, including `--interface any`, an explicit snaplen or promiscuous value, and `--pcap-buffer-size`, even at their defaults. Live eBPF admission cannot be combined with file input.

All hunter commands resolve `pcap_timeout_ms` from `LIPPYCAT_PCAP_TIMEOUT_MS`, then legacy `PCAP_TIMEOUT_MS`, then YAML, then the `200` millisecond default. There is no dedicated CLI flag. Values must be unsigned decimal integers from `0` to `2147483647`; explicit zero selects `200` milliseconds. Empty, negative, malformed, wrongly typed and overflowing values fail before debug listeners, stores or capture startup. A valid higher-priority value can override an invalid lower-priority value. The resolved request is copied into live capture rather than reread from global configuration. Startup diagnostics report requested and effective configured milliseconds and configured source scope; configured offline-file input marks it inapplicable and reports no effective read timeout. A live backend that cannot accept the typed request rejects startup before opening its handle. This setting does not guarantee operating-system wakeup timing.

File input keeps the selected delivery profile. Packet hunters default to best effort. Use verified mTLS with a client certificate for the hunter ID and a processor that supports file replay. The hunter keeps pending packets in memory and waits at EOF for the processor to finish accepted output. An uncertain send fails the pass. Reliable packet replay uses sender and receiver stores and waits for custody and loss coverage at the configured receipt scope. The active file capture policy stays fixed for the configured number of passes.

Explicit event mode supports `reliable` and `memory-only` delivery profiles for file input, with packet fallback disabled. EOF joins native protocol analysis and dispatcher sink admission, then waits for receiver acknowledgements of the sealed producer target. Reliable acknowledgements confirm durable receiver custody; memory-only acknowledgements confirm volatile receiver acceptance. A later corrupt record drains the accepted prefix and returns the source error. Cancellation preserves unacknowledged reliable custody. Completion still requires the final status acknowledgement. Original capture times and source identities remain unchanged; EOF does not invent a future analysis timestamp.

An assigned event rejected by the wire encoder, including a Go-zero (`time.Time{}`) timestamp, produces an exact transport loss. The existing event loss report distinguishes that failure from a kind unavailable to the peer and from an assigned event omitted by destination policy. Analysis refusals before an event receives an identity stay in the analysis counter. Each of these observations is separate from packet-drop totals.

After each source EOF, a finite hunter reports `WARNING` while accepted output drains, unless a source or terminal fault requires `ERROR`. Queued originals retain their capture epoch; EOF neither replaces their authority nor renews it. After the final pass’s readers, protocol finalizers and selected delivery profile settle, clean EOF reports `STOPPING`; a source corruption error keeps `ERROR` precedence.

Finite completion publishes a final heartbeat through the active generation’s sole sender and waits for that request’s own acknowledgement before success and transport teardown. An earlier periodic acknowledgement cannot satisfy it. The existing send timeout (5 seconds by default) bounds the entire final-status queue/send/acknowledgement operation, not the preceding capture or custody drain. A stop request starts the configured shutdown budgets; remaining total time also bounds final publication. Failed final publication returns an error, joined with any source error, rather than clean success. The post-custody `raw_packets` snapshot exposes the acknowledged sequence and retained queue in processor status/topology and CLI JSON; an absent legacy snapshot is unavailable, not a measured zero.

Processor status/topology and CLI JSON expose retained reliable-packet state through `raw_packets`; the remote Statistics view shows **Reliable packet custody** per hunter. Treat unavailable legacy values, restored-unknown age and last-known faulted gauges separately from a healthy empty spool. See [retained custody diagnostics](processor-failover.md#inspect-retained-custody) for field units and availability.

With the reliable packet stores and mTLS paths already configured:

```bash
lc hunt --processor receiver:55555 --packet-delivery-profile reliable \
  --read-file one.pcap --read-file "segment,2.pcapng.gz" \
  --no-filter-policy allow
```

See [reliable packet setup](processor-failover.md#failover-and-reliable-delivery) for store initialization, receipt scope and certificate requirements.

### Your First Distributed Capture {#your-first-distributed-capture}

Start a processor (see [Chapter 8](process.md) for full details):

In Terminal 1, start the processor:

<!-- i18n:skip -->

```bash
lc process --listen :55555 --write-file /tmp/captured.pcap \
  --tls-cert server.crt --tls-key server.key
```

In Terminal 2, start a hunter:

<!-- i18n:skip -->

```bash
sudo lc hunt --processor localhost:55555 -i eth0 --tls-ca ca.crt --no-filter-policy allow
```

The hunter captures packets on `eth0`, batches them, and streams them to the processor via gRPC. The processor writes everything to `captured.pcap`.

## Processor Failover {#processor-failover}

Use `--processors relay-a:55555,relay-b:55555` instead of `--processor` for ordered alternatives. One processor is active at a time. Startup tries candidates in order; failed setup or reconnection advances to another candidate. A working backup stays active when an earlier candidate recovers. There is no automatic failback. This feature works without LI or a common central processor.

`--processor-attempt-timeout` bounds each setup attempt (default `10s`). `--processor-reconnect-attempts` defaults to `1`; `0` advances immediately after disconnection. Unavailable candidates have separate exponential backoff with jitter. YAML `retry_initial` and `retry_max` default to `1s` and `60s`. Durations must be positive, the initial delay must not exceed the maximum, and the reconnect count must be nonnegative. While all processors are cooling down, selection status retains the last setup or negotiation failure reason until the next attempt.

<!-- i18n:skip -->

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

The hunter chooses a processor from explicit CLI flags, then from `LIPPYCAT_HUNTER_PROCESSOR_ADDR` or `LIPPYCAT_HUNTER_PROCESSORS`, then from the selected YAML file. Choose either a scalar address or an ordered list at the highest supplied priority. The environment list uses comma-separated addresses. Lists must contain valid, unique `host:port` addresses. Endpoint objects support `address` and optional `tls_server_name`. Credentials and verification policy come from existing TLS configuration. A server-name override requires TLS.

The retry settings read `LIPPYCAT_HUNTER_FAILOVER_ATTEMPT_TIMEOUT`, `LIPPYCAT_HUNTER_FAILOVER_RECONNECT_ATTEMPTS`, `LIPPYCAT_HUNTER_FAILOVER_RETRY_INITIAL` and `LIPPYCAT_HUNTER_FAILOVER_RETRY_MAX` before YAML and defaults. Explicit timeout and reconnect-attempt flags take precedence. Reconnect attempts use decimal digits and preserve explicit `0`.

Raw packets default to best effort. Optional reliable raw delivery uses explicitly initialized stores and signed receiver or central receipts; signed shared policy can reconcile cold backup filters. See [Failover and Reliable Delivery](processor-failover.md#failover-and-reliable-delivery) for authenticated relay delegation, configuration, provisioning, upgrade order and the exact retention and delivery limits.

Raw packet forwarding and remote packet subscriptions negotiate support for either 8-bit or 32-bit link-layer codes. Missing capability information means 8-bit support (`0..255`); mutually negotiated 32-bit support preserves wider codes, including SLL2 (`276`). The selected width stays fixed for that connection. A legacy upstream raw fallback without stream negotiation remains limited to 8 bits.

Packets outside the selected width are rejected. Ordinary forwarding counts these rejections as packet loss; reliable raw batches remain retained and pending under the configured retention rules. Numeric preservation does not guarantee a decoder or virtual-interface support for that link type.

Nonfragment packet capture uses an explicitly negotiated original-packet view profile (`packet_view_profile: 1`). Packet bytes, link type, capture lengths and timestamp describe the physical observation. A bounded, versioned recipe records validated VXLAN extraction or ESP-NULL transport rewriting; receivers replay that recipe for analysis without borrowing local configuration or earlier confirmation traffic. The recipe grants no capture, selection or LI authority. Invalid supplied recipes are rejected without falling back to another interpretation.

With packet view profile `1`, a complete physical frame can carry an IPv4 fragment through up to 16 validated VXLAN and ESP-NULL decoding steps. The last step extracts the fragment’s Ethernet frame from VXLAN. The hunter matches the inner fragment, and the processor writes the physical outer frame with its original link type, lengths and capture time. Each forwarding hop needs profile `1`. By default, a datagram assembled from several physical records travels as one derived packet.

The representation stays fixed for each registration and stream, including relays and monitoring subscriptions. A peer that selects legacy profile `0` cannot receive original-plus-recipe products: best-effort forwarding rejects and counts the whole batch, reliable delivery retains custody, and an incompatible monitoring subscription fails explicitly. Existing retained packets without a recipe keep their historical interpretation. To send each original contributor to a reconstructed datagram, see [live VoIP capture](#preserve-live-ip-fragments) or [finite VoIP packet replay](#ordered-file-input).

### Raw packet destination access {#raw-packet-destination-access}

Use `--destination-access enabled|blocked`, YAML `hunter.destination_access`, or `LIPPYCAT_HUNTER_DESTINATION_ACCESS` to control the reliable raw-packet destination. Explicit flags override the exact environment variable, then the selected configuration file, then the `enabled` default. Only the strings `enabled` and `blocked` are accepted; empty, differently cased, whitespace-padded and non-string values are rejected.

Explicit use requires reliable raw packet delivery, packet forwarding without event fallback, a persistent packet spool, a configured receiver and verified mutual TLS. It does not configure event destination access.

Omitting the setting preserves a saved block. Explicit `blocked` is persisted before connection workers or native protocol analysis start. Explicit `enabled` can clear only the exact startup block for the complete producer identity after a fresh, nonce-bound signed grant from the same logical destination and pinned receipt authority. A readiness receipt or an older peer cannot enable a saved block. Reconnect, capture-epoch replacement and delayed callbacks cannot clear a newer block; a later authenticated denial requires another explicit request on restart.

On blocked startup, the hunter runs its control connection and retention maintenance, but defers native protocol constructors, packet capture and the raw producer. Existing retained custody and valid receipts remain effective. Configured retention commits exact loss coverage before deleting expired payload, including while disconnected. Blocking does not purge the spool. For deliberate payload removal after stopping and joining the hunter, use [offline spool purge](../part4-administration/cli-admin.md#offline-spool-purge); it commits exact loss coverage and a fresh block without resetting identity or acknowledging delivery.

Bare RPC status errors, network failures and TLS failures do not persist a block. A denial must be a fresh signed decision for the exact source and destination, issued after source authentication. The current processor issues signed grants only; it does not yet issue signed denial decisions. A verified denial received from a compatible peer stops local production before durable block publication.

The `selected_packet_products` counter measures envelopes that survive selection when hunter or tap seals a packet batch, before queue or custody admission. The processor shows the current source count separately from received batch snapshots. Sending or replaying a sealed batch does not increment it. A present zero is measured. Event-only hunters and older peers can omit the field.

Reliable raw hunters report `raw_destination_refused_packet_products` as a cumulative source counter in heartbeat status and sealed batch statistics. It counts selected packet products that the destination policy refuses before raw sequence assignment. The processor carries heartbeat and received batch observations separately. The counter is independent of transport loss, retention loss and custody receipts. A reported zero means the reliable raw owner observed no refusals in its current lifetime. Older sources, best-effort delivery and local tap omit this diagnostic.

### Graceful Shutdown {#graceful-shutdown}

`--shutdown-drain-timeout-ms` defaults to `5000` milliseconds; `--shutdown-timeout-ms` defaults to `10000`. Their YAML keys are `hunter.shutdown_drain_timeout_ms` and `hunter.shutdown_timeout_ms`; their exact environment variables are `LIPPYCAT_HUNTER_SHUTDOWN_DRAIN_TIMEOUT_MS` and `LIPPYCAT_HUNTER_SHUTDOWN_TIMEOUT_MS`. Explicit flags override environment, YAML, then defaults. Values must be positive decimal integer milliseconds within the platform integer and duration range, with drain no greater than total. Invalid selected values fail before startup.

The command installs its shutdown owner before resourceful hunter construction and protocol setup, including the optional VoIP RTP admission session. A stop during those phases starts the same two budgets and cancels unfinished setup. Successfully installed native workers retain their accepted-work lifetime. Constructor/setup calls and any partial cleanup remain owned until they actually finish; a deadline result does not authorize a replacement session or release their resources.

The first stop request fences new capture, registration, reconnect, replacement and replay-pass setup. Already accepted work can drain through its existing authenticated lane under its original identity and unexpired authority. Shutdown does not renew leases or grant new selection. Revocation, expiry, authenticated rejection and genuine disconnection remain effective; reliable custody stays retained when publication is no longer authorized.

Both budgets start at that first request; repeated signals do not extend them. Drain expiry cancels accepted work and stops waiting for remote delivery, preserving unacknowledged durable custody. The total budget includes cleanup and final status publication. A final heartbeat uses only the pinned ready registration; it cannot reconnect to obtain a new lane. Cleanup also joins the heartbeat sender and receiver; a final status acknowledgement alone is not an owner join.

Shutdown distinguishes `incomplete_delivery`, `cleanup_failure` and `deadline_exceeded` from clean completion, while preserving original failure causes. A deadline result with `owner_joined=false` leaves resources exclusively owned by the still-running cleanup owner. Partially constructed resources, protocol sessions and persistent stores remain with that owner until their users and cleanup actually finish; the command never forces a store closed underneath a worker. Later cleanup failures are logged because the returned deadline result cannot be changed.

### Terminal Failures {#terminal-failures}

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

### Capture totals {#capture-totals}

The source's `packets_captured` total counts each successfully read original record before reconstruction, selection or queue admission. Queue refusal, deferred fragments and the absence of a connected consumer do not erase those captures. Reconstructed SIP packets, derived views, events and transport retries do not add captures. The cumulative total lasts for one hunter or tap run and survives route or capture-buffer replacement.

Kernel receive/drop statistics and the processor's received-packet total have separate populations. A processor can receive fewer products than original source records, particularly with fragment reconstruction or event forwarding. Legacy drop counters can overlap; summing them does not yield a unique count of lost original packets.

## Packet or Event Forwarding {#packet-or-event-forwarding}

Hunters default to `--forward-mode packets` for compatibility. The processor
receives raw packets, owns protocol analysis, and can provide PCAP output,
packet-oriented TUI views, virtual-interface injection, and later reanalysis.

With `--forward-mode events`, analysis moves to the hunter. Only normalized
connection, DNS, TLS, HTTP, SMTP, RADIUS, and file-metadata events cross the
network;
raw packets and file content do not. The central processor can log and display
the negotiated events, but cannot reconstruct packet evidence, rerun analysis,
or provide packet-dependent output for that producer.

<!-- i18n:skip -->

```bash
sudo lc hunt --no-filter-policy allow -P processor:55555 -i eth0 --forward-mode events \
  --event-delivery-profile reliable \
  --event-spool-dir /var/lib/lippycat/event-spool \
  --event-destination-id central-events --event-trusted-cert central.crt \
  --tls-cert node.crt --tls-key node.key --tls-ca ca.crt
```

The default reliable profile retains unacknowledged batches in a recoverable
edge spool. `memory-only` lowers disk use but acknowledged queue admissions may
be lost if the processor crashes. Configure byte/age limits and choose
`drop_oldest` or `drop_new`; loss remains visible in hunter status.

Hunter status includes `stats.event_loss_status` when supported. `lc show hunter` returns the nested JSON, and remote TUI statistics show pending event-loss observations. Dispatcher refusals before and after identity allocation are separate from loss metadata. Volatile local pending loss, spool-pending loss and retained carrier observations remain separate populations; each kind reports count-only observations, exact event cardinality and range units. They can overlap and must not be summed as unique lost events.

Collector and dispatcher epochs identify independent measurement lifetimes. Missing telemetry or an unsupported version is unavailable; a supported report with no producer or dispatcher identifies an absent owner. A health-only heartbeat preserves the last observation, while a new registration or a stats-bearing legacy report clears it. Spool durability describes the sender’s actual storage, independently of the processor’s `memory-only` ingress profile. Terminal, sequence-exhaustion, overflow, closed, uncertainty, checkpoint and capacity flags qualify the counts. Saturated counts are lower bounds; closed snapshots describe last held metadata. Status reads never flush, expire or advance custody and do not establish freshness after disconnection.

`producer.delivery` separates event transport observations from loss metadata. Version 1 and a nonempty `counter_epoch` identify one client lifetime across stream replacement; restart or a new client starts fresh counters. `batch_send_attempts` and `event_product_send_attempts` count actual send calls, including failures. Repeat counters classify the same highest attempted batch sequence; older attempts are unclassified rather than reconstructed from retained history. `acknowledged_batches` and `acknowledged_event_products` count actual retained records and events retired by committed ordinary ACKs. Independent loss-report attempts and successes remain separate and retire no ordinary custody.

`ack_controls` counts accepted scoped cumulative ACK observations. `duplicate_ack_controls` means the same cumulative sequence as the preceding accepted ACK within this client; it does not mean a repeated signed receipt. `nonadvancing_ack_controls` counts observations with no actual record retirement and overlaps duplicates. Do not add these counters together or infer unique delivery, packet totals, rates, health or flow control from them. Counter saturation is sticky and makes affected values lower bounds; its epoch and overflow remain independent of loss metadata.

Spool `retention_version: 1`, `available: true` and `retention_available: true` qualify `logical_record_bytes`, `physical_record_bytes` and `pending_records`. An uncertain staged record set is unavailable even when older loss metadata remains readable. Physical bytes cover retained and cleanup-pending record storage, excluding manifest, journal and lock files; they must not be added to logical or pending-loss metadata bytes. Interpret `oldest_age_ns` only when `oldest_age_state` is `known`, including measured zero. `empty` describes records rather than pending loss metadata; `restored_unknown` means recovered records lack a local elapsed-time origin, and `unavailable` means age cannot be established. Live age uses elapsed time independently of wall-clock retention rules. Older or unsupported versions are unavailable. These passive fields reach processor status, topology, CLI JSON and source-scoped remote Nodes/Statistics without expiring or acknowledging work.

Configure the authenticated immediate receiver before enabling reliable events. See [Event receiver binding](../part4-administration/operations.md#event-receiver-binding) for mTLS, custody scope, immutable storage identity and migration, and the [configuration reference](../appendices/config-reference.md#event-receiver-binding-settings) for flags, YAML and environment variables.

### Event destination access {#event-destination-access}

Use `--event-destination-access enabled|blocked`, `hunter.events.destination_access`, or `LIPPYCAT_HUNTER_EVENTS_DESTINATION_ACCESS` to control the bound event destination. Explicit flags override the environment, then YAML, then defaults. Values are exactly `enabled` or `blocked`. Explicit use requires event forwarding to a configured processor, a logical destination and certificate pin, verified mutual TLS, and a persistent event spool. Omitting the setting preserves a saved block even though the default is `enabled`.

Event spool checkpoints and journal metadata with duplicate or case-equivalent JSON field names are rejected before recovery changes files, including earlier storage versions. Such metadata cannot choose a different destination or turn a saved block into enabled access. Preserve the complete directory unchanged for explicit recovery; do not edit keys, remove access state or relabel retained work. Valid earlier formats and unique legacy extension fields retain their existing compatibility rules.

An explicit `blocked` request is persisted before connection workers and event analysis start. An explicit `enabled` request can clear only the exact block saved at startup, after the current producer receives an accepted Open over verified TLS from the matching logical receiver and pinned authority. Reconnect, producer replacement and delayed callbacks cannot clear a newer block; a later rejection requires another explicit request on restart.

While blocked, the hunter stops packet analysis for event production and refuses new delivery-identity assignment across producer replacement. Events already assigned retain exact omission accounting; retained payload, valid receipts and loss-only delivery remain under custody. A joined maintenance worker enforces configured age retention without a connected processor or accepted Open, committing exact loss before deleting expired payload. Storage or loss-capacity failure stops forwarding instead of deleting unaccounted custody.

Only `Unauthenticated` or `PermissionDenied` from the same event stream after verified destination headers and TLS binding persist `authentication_rejected` or `permission_denied`. The current connection and producer policy are checked before persistence, and the rejected stream is retired. Network failures, TLS failures, pre-header status errors and errors from separate operations cannot establish this proof.

### Operating the reliable event spool {#operating-the-reliable-event-spool}

`--event-spool-max-bytes` defaults to `1073741824` bytes (1 GiB); `0` leaves logical byte capacity unlimited. Use `LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_BYTES` or `hunter.events.spool.max_bytes` for configuration. Values must fit an unsigned 64-bit integer; text uses decimal digits only. See [hunter configuration](../appendices/config-reference.md#hunter--hunter-node) for precedence, accepted YAML types and rejection rules.

Give each hunter its own spool directory and monitor both its configured limit
and filesystem free space. Encoded record payloads are limited to 4 MiB even
when total spool storage is unlimited; if an event or its exact loss report
cannot be stored, forwarding stops instead of hiding the loss. For recovery
behavior and the safe response to startup or durability errors, see
[Event spool storage and recovery](../part4-administration/operations.md#event-spool-storage-and-recovery).

Event capability and analysis policy are negotiated. Bound event modes fail closed and reject packet fallback. Only unbound `memory-only` compatibility mode may explicitly allow `--event-fallback-to-packets`, subject to protocol-specific restrictions. Packet mode remains the default for packet-only peers.

Metadata is not anonymous: URLs, mail addresses, DNS names, certificates, and
file attributes may be sensitive. Use TLS/mTLS, authorize node identities,
restrict and encrypt spool storage, and apply retention limits.

For quick local testing without TLS:

Start the processor in insecure mode (testing only):

<!-- i18n:skip -->

```bash
lc process --listen :55555 --write-file /tmp/captured.pcap --insecure
```

Then start the hunter in insecure mode (testing only):

<!-- i18n:skip -->

```bash
sudo lc hunt --processor localhost:55555 -i eth0 --insecure --no-filter-policy allow
```

## Protocol-Specific Hunters {#protocol-specific-hunters}

Like `sniff`, `hunt` has protocol subcommands that add specialized filtering and analysis.

### VoIP Hunter (`hunt voip`) {#voip-hunter-hunt-voip}

The VoIP hunter is the most commonly used mode. It captures SIP/RTP traffic with intelligent call buffering — packets are held locally until a call matches the processor's filters, then forwarded. Unmatched calls are dropped at the edge, reducing bandwidth by 90%+.

**Upgrade behavior:** VoIP hunters now receive application filters with eBPF
disabled. An earlier interface mismatch could select calls broadly despite
installed distributed identity or IP filters. **`--no-filter-policy` defaults to
`deny`: an empty applicable filter set forwards no calls.** The repair can reduce
forwarded traffic after upgrading. To intentionally select broadly, use an empty
applicable filter set with `--no-filter-policy allow`; `allow` does not override installed
filters or explicit capture predicates. See the repository changelog for the
release behavior changes.

A live `hunt voip` parser can finish a TCP SIP message before its selection callback runs. If the capture policy is replaced in that interval, the hunter discards the delayed message before it can match a new rule or register a media endpoint. A transport reconnect that preserves the capture generation can still deliver the callback.

Live RTP waiting for a call decision retains the call lifetime and any selection evidence already available. If signalling first selects the call later, the RTP can inherit that decision within the same capture generation. A reused Call-ID or endpoint cannot transfer an earlier dialog’s matches to the new dialog. An independent direct match on the RTP packet can still select it.

If another call claims the endpoint while direct IP matching is in progress, the hunter keeps the original packet and its direct filter IDs. It clears the Call-ID and inherited filter IDs from that endpoint.

Buffered live RTP keeps its own capture interface, link type, timestamp and record lengths. This also applies when SIP on another interface in the same configured mirror domain selects the call.

VoIP hunter with TLS:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor processor:55555 -i eth0 --tls-ca ca.crt
```

VoIP hunter with BPF optimization for a specific SIP port:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor processor:55555 -i eth0 \
  --sip-port 5060 --tls-ca ca.crt
```

VoIP hunter with selective media capture on Linux:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor processor:55555 -i eth0 \
  --rtp-ebpf --sip-port 5060 --tls-ca ca.crt
```

With `--rtp-ebpf`, RTP/RTCP endpoints are learned from matched calls' SDP;
`--rtp-port-range` is unnecessary. `--sip-port` is optional and narrows signaling
capture. Media is captured only after selection and endpoint publication, so
earlier RTP is not buffered. An explicitly configured RTP range still restricts
learned endpoints. See [selective media capture with eBPF](../part5-advanced/voip.md#selective-media-capture-with-ebpf).

VoIP RTP admission settings under `hunter.voip.rtp_ebpf` and `tap.voip.rtp_ebpf` are checked before debug listeners, stores or kernel setup, even when admission is disabled. Booleans accept only true/false; counts require positive integers or unsigned decimal text, and `shadow_sample_every` must fit uint32. Durations accept positive duration strings or integer nanoseconds. Nulls, fractional counts, overflow and invalid mode/policy names fail. Changed flags override the corresponding lower-priority leaf, including explicit false. Startup uses the checked, detached candidate. Existing defaults, enabled-session representation limits and interface-domain rules remain unchanged; mode or policy alone never enables admission.

VoIP hunter with a custom RTP port range:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor processor:55555 -i eth0 \
  --rtp-port-range 8000-9000 --tls-ca ca.crt
```

VoIP hunter with mutual TLS:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor processor:55555 -i eth0 \
  --tls-cert hunter.crt --tls-key hunter.key --tls-ca ca.crt
```

**How call buffering works** ({{#figure fig-voip-hunter-flow}}):

<!-- i18n:skip -->

<figure id="fig-voip-hunter-flow">

<!-- i18n:skip -->

```mermaid
flowchart LR
    C[Capture] --> D[Detect SIP/RTP]
    D --> B[Buffer per call]
    B --> M{Filter match?}
    M -->|Yes| F[Forward to processor]
    M -->|No| X[Drop]
```

<figcaption>VoIP hunter buffering and filtering flow.</figcaption>

<!-- i18n:skip -->

</figure>

1. Hunter captures SIP and RTP packets
2. Packets are buffered locally, grouped by SIP Call-ID
3. Filter subscription receives filters from the processor (SIP user, phone number, IP)
4. Buffered packets are matched against filters
5. Only matched calls are forwarded — SIP signaling and associated RTP media

Filters are managed centrally by the processor and pushed to hunters. Hunters don't configure call filters locally. Use `lc set filter` / `lc rm filter` for live filter changes; see [Chapter 10](../part4-administration/cli-admin.md) for CLI administration.

#### Preserve Live IP Fragments {#preserve-live-ip-fragments}

For live `hunt voip`, `--preserve-fragment-originals` sends the original IPv4 or IPv6 records over verified mutual TLS. The terminal processor verifies reconstruction, processes one logical datagram and writes each original record to configured PCAP output in its arrival order within the group. Both delivery profiles confirm stream readiness for the live capability before capture starts. LI handover, learned capture and packet-monitor subscriptions reject live fragment groups.

Best-effort live forwarding works directly or through one or more compatible packet relays. Configure the relays' packet upstreams and [delegate the original hunter ID at each hop that receives from a relay](processor-failover.md#authenticate-relay-origins). The route confirms the original-packet view, live fragment version and origin authorization before capture starts. Each origin uses a separate bounded stream. The terminal processor owns analysis and PCAP output for the whole stream. The hunter keeps pending best-effort packets in memory. Durable spools and signed custody receipts apply to reliable delivery.

With `--packet-delivery-profile reliable`, use `--packet-ack-scope=central` to forward through compatible relays. Pin the terminal destination and its receipt-signing certificate. Every hop uses verified mutual TLS and pins `live_fragment_originals_version: 1` to its packet registration. At each processor that receives from a relay, `processor.relay_origins` must allow that relay to carry the original hunter ID. The hunter verifies the terminal processor's signed readiness for a central route. Relays forward the original records and custody receipts. The terminal processor verifies and commits each group before signing its receipt. See [reliable packet setup](processor-failover.md#retain-reliable-raw-packets).

Reliable forwarding uses spool format 6 at the hunter and custody format 5 at the terminal processor, including through relays. A prepared spool requires the live capability even when the flag is omitted. A route that cannot confirm the live version leaves pending groups in the origin spool. The live capability is independent of the file replay profiles. Keep the complete store directories for recovery with compatible binaries.

A reconstructed datagram needs independent selection. All contributing fragments must arrive on the same capture handle under one current policy publication. The exact kernel filter must admit every contributor. SIP or RTP port restrictions can exclude later IP fragments, which typically lack a transport header.

### DNS Hunter (`hunt dns`) {#dns-hunter-hunt-dns}

Captures DNS queries and responses for forwarding to the processor.

DNS hunter:

<!-- i18n:skip -->

```bash
sudo lc hunt dns --no-filter-policy allow --processor processor:55555 -i eth0 --tls-ca ca.crt
```

UDP-only DNS hunter with custom ports:

<!-- i18n:skip -->

```bash
sudo lc hunt dns --no-filter-policy allow --processor processor:55555 -i eth0 \
  --dns-port 53,5353 --udp-only --tls-ca ca.crt
```

**DNS-specific flags**: `--dns-port` (default: 53), `--udp-only`.

In `hunt dns --forward-mode events`, domain selection runs after a complete UDP message or length-delimited TCP message has been reconstructed. All question names, answer owner names and CNAME targets participate in matching. Each completed message is selected independently, including messages sharing a TCP segment. Rejected DNS messages do not emit related tunneling notices. Connection and inventory observations remain independent of domain selection.

Generic `hunt` DNS field matching remains packet-local and requires a complete valid UDP message or exactly one complete length-prefixed TCP message. Dedicated `hunt dns` packet mode also reconstructs split and coalesced TCP messages within its shared retention limits. It matches question names, answer owner names and CNAME targets, retaining and forwarding each original captured packet at most once. It does not forward synthetic reconstructed packets. Link padding outside the declared IP envelope is permitted.

Dedicated TCP DNS field selection requires an observed SYN to establish the framing generation; data without that SYN needs independently captured IP or explicit no-filter authority, without inferring a message boundary. A coalesced original requires a surviving DNS match for every message it contains, unless independently captured IP or explicit no-filter policy authorizes that original. Inherited filter IDs include only IDs common to every message owner. Capture-predicate lifetimes are rechecked at producer admission and sealing. Final policy rejection is distinct from analysis failure and packet loss.

Dedicated DNS event forwarding also requires an observed SYN before a TCP DNS message can reach domain selection. The TCP-capable reliable profile is `dns-completed-selection-v2`. Before switching, drain pending version 1 records with their original build and configuration or use a separate spool. `--udp-only` uses `dns-completed-selection-v1`.

The configured DNS ports restrict capture and native DNS analysis; detector hints cannot widen that list. `--udp-only` disables TCP DNS reconstruction in both packet and event modes. DNS event mode rejects `--event-fallback-to-packets`. Policy changes discard unfinished old analysis before replacement selection begins. Pending records from an earlier profile must be drained using that profile before switching.

DNS settings resolve explicit flags before environment, YAML and defaults. `--dns-port` uses `LIPPYCAT_HUNTER_DNS_PORTS` or `hunter.dns.ports`; `--udp-only` uses `LIPPYCAT_HUNTER_DNS_UDP_ONLY` or `hunter.dns.udp_only`; `--detect-tunneling` uses `LIPPYCAT_DNS_DETECT_TUNNELING` or `dns.detect_tunneling`. Ports require distinct decimal values from 1 through 65535. Explicit canonical `--dns-notices` settings retain precedence over the legacy tunneling switch.

DNS event correlation requires matching capture scope, transport endpoints, transaction ID, opcode and every question, with the same TCP connection generation when applicable. Ambiguous ID reuse, missing questions or capture times, and unmatched responses remain unassociated. Queries are observed before output selection; correlation never grants selection. Pending queries and tombstones share limits of 10000 entries, 16 MiB of logical metadata and a 30-second capture-age horizon. Taints with unavailable capture time wait for the next known capture observation before that horizon starts. Capacity refusals and unclocked observations conservatively delay new association; existing independent owners remain usable. Offline expiry follows capture-time high-water marks; live idle expiry uses elapsed local time. Capture or policy replacement clears correlation, while transport reconnect preserves the running capture state. These correlation limits are separate from the DNS analysis retention budget.

`--dns-buffer-bytes` defaults to 67108864 bytes (64 MiB); `--dns-max-sessions` defaults to 100000 active TCP sessions. Both apply to packet and event modes and require strictly positive integers that fit the native integer range. Explicit flags override `LIPPYCAT_HUNTER_DNS_BUFFER_BYTES` / `LIPPYCAT_HUNTER_DNS_MAX_SESSIONS`, then `hunter.dns.buffer_bytes` / `hunter.dns.max_sessions` in YAML, then defaults. Settings are validated before debug, capture or network setup.

The DNS byte and session budgets are shared across all capture sources and namespaces in one producer. Packet mode includes retained originals, framing, metadata and selection evidence; event mode includes native connections and descriptors, provenance, capture marks and sequence ranges, application buffers, queued reassembly pages and message projection workspace through selection and publication. The byte budget measures logical retained storage, not Go heap or RSS. Query correlation keeps its additional pending-query and byte limits within the shared allowance. Connection/inventory trackers, dispatcher queues, selector-owned state and idle allocator caches retain their separate bounds. The byte limit may refuse admission before the session limit is reached.

A refused TCP workspace, session or source admission requires a fresh SYN before that flow can resume analysis. Failure to retain metadata context may conservatively fence owners whose affected scope cannot be identified. Reservation refusals report analysis incidents. In packet mode, raw loss counts only unpublished originals that cannot be analyzed or retained; valid nonmatches are not loss, and independently authorized originals already published are not counted again. In event mode, analysis-loss attempts are not kernel packet-loss, raw-packet-loss or event-sequence-loss counts. Malformed messages, framing gaps and conflicting retained bytes cannot supply DNS semantic selection.

Packet-mode DNS reports these lost originals in `dns_analysis_lost_original_records`. Hunter heartbeats and sealed packet batches sample this counter separately. DNS analysis incidents still report through `analysis_losses`. The DNS original-record counter is independent of the legacy drop total. Older hunters could report these DNS losses in `queue_losses`, which serves event dispatcher and sink accounting on upgraded hunters.

Canonical DNS analysis now projects the validated decoded message directly. This corrects answer offsets after multiple questions, uses distinct NS, PTR and CNAME targets, and preserves AD/CD flags. Complete strict wire validation remains required; no wire format, event schema or dependency changes are involved.

Native DNS packet tunneling evidence is separated by validated capture source and checked VLAN/tunnel path. Producer, session, capture epoch, file and interface facts keep same-domain query counts and scores independent across sources. Repeated messages from one physical source accumulate evidence; changing selection rules does not create a new source. A native message without validated source context supplies stateless entropy without retained tunneling evidence. All sources share the existing detector limits. Enrichment scores grant no packet-selection authority; canonical event notices retain their separate detector.

DNS tunneling input already outside its configured evidence window keeps stateless entropy but supplies no retained evidence, source list, debounce state or notice. A stale query cannot evict a fresh domain. DNS packet observations and raw output remain independent of this refusal.

Event analysis expires connection summaries and protocol associations before each valid record can reuse them, including records within one transported batch. Expiry uses the selected clock domain’s monotonic high-water. Connection, TCP and DHCP/NTP deadlines are inclusive; other analyzers retain their configured age boundary. Backward records can be accounted as new observations, but cannot merge into retired summaries, recover expired DHCP/NTP associations or complete expired SMTP DATA transactions. Invalid records do not advance expiry. Physical event timestamps and the separate live and replay clocks remain unchanged; timer progress does not become capture-order progress.

Event flow UIDs are scoped by producer, supplied producer session, capture epoch, logical source, file identity and ordered encapsulation. Physical interfaces remain separate unless a supplied observation domain explicitly groups mirrors; known-zero facts remain distinct from unavailable facts. Community ID remains based on the normalized packet tuple, so separate sources can share a Community ID while retaining different UIDs. Invalid source identifiers retain stateless metadata and Community ID without a cached UID. Identity-cache retention and connection-summary retention remain independent.

Ordinary transported packets supply an observation domain only when its known flag is set. Event analysis imports that domain when the supplied immutable scope has none, including domain zero, while preserving the rest of the scope. A domain already present in supplied scope takes precedence. Unknown domains do not become known zero. Explicit same-domain mirror grouping applies to these packets as it does to native capture.

Active connection summaries and native TCP generations keep their established UID when the reuse cache expires or evicts an entry. Explicit mirrors share that identity while retaining separate physical summaries. Completed messages keep their originating generation’s UID during EOF or replacement. Identity lookups leave observation clocks and connection deadlines unchanged. Once every summary and parser owner retires, configured cache retention again governs reuse; an unexpired cache entry can supply the same UID to a later observation. A replacement TCP generation cannot borrow identity from its retired parser, while an active summary or cache entry can still supply an existing UID.

Event analysis keeps the checked VLAN and tunnel path separate from immutable source facts. Decoded views retain stripped VXLAN endpoints and VNI, ESP endpoints and SPI, and visible ordered VLANs when those facts are available. Different checked paths cannot share event UIDs, TCP reconstruction or protocol associations. A known empty path differs from an unavailable path; inconsistent native or reconstructed path claims are rejected before analysis state is reused. File protocol detection also preserves an explicitly supplied physical interface index from Linux cooked capture, independently of the file’s interface-block identity and display label.

The analysis revision `network-observations-v13` changes policy fingerprints for every event profile, including non-DNS profiles. Pending records from an earlier version or an unversioned profile are preserved and refused by the new profile; drain them under their original version and profile. Once drained, the spool can rotate to the new profile.

### HTTP Hunter (`hunt http`) {#http-hunter-hunt-http}

HTTP packet-mode reader queues, pipe pumps, comparison ranges and chunk descriptors share the existing HTTP byte allowance across directions and capture sources. Reservations precede copying or allocation and remain until the last reader or pump reference ends, including after an integrity failure. A metadata-only refusal stops the affected generation without evicting another source. Copied reader payload is charged once; configured defaults and limits are unchanged.

Captures HTTP traffic with optional host/path/method filtering at the edge.

HTTP hunter with host filtering:

<!-- i18n:skip -->

```bash
sudo lc hunt http --no-filter-policy allow --processor processor:55555 -i eth0 \
  --host "*.example.com" --http-port 80,8080 --tls-ca ca.crt
```

**HTTP-specific flags**: `--http-port`, `--host`, `--path`, `--method`, `--status`, `--keywords`, `--capture-body`, `--max-body-size`, `--http-buffer-bytes`, `--http-max-sessions`, `--http-max-header-bytes`.

Use `--forward-mode events` to send selected normalized HTTP and file-metadata events instead of original packets. Local content predicates and remote IP/host/URL alternatives select complete reconstructed messages, including captured request authority for responses. HTTP content selectors do not suppress independent connection and inventory observations about capture-eligible traffic. Packet mode retains its original-byte and shared-message ownership rules.

Native HTTP field selection requires complete physical capture records. An independent raw packet match can still retain a short record when no local content filter must match.

Dedicated HTTP event framing requires complete physical capture records. The `http-completed-selection-v2` profile leaves pending version 1 records in their original spool. Drain them with the previous build and configuration before switching, or use a separate spool.

`--http-buffer-bytes` defaults to 67108864 bytes and bounds aggregate active HTTP retention across interfaces and sessions. In packet mode it covers retained originals, framing, metadata and selection evidence; in event mode it covers active framing, provenance and parser workspace. This is logical accounting, not an RSS limit. The byte limit can refuse another session before `--http-max-sessions` is reached. Connection/inventory trackers, event queues, accepted file analysis and transport custody retain their separate limits.

In packet mode, `lc show config --effective --protocol http` checks the same framing and fixed processor workspace as `hunt http` for live capture and file replay.

Event mode has a combined 1 MiB framing envelope per connection. Body keyword matching requires `--capture-body` and inspects at most `--max-body-size` preview bytes; header and preview limits above the event envelope are rejected before startup. Resource exhaustion stops affected HTTP framing rather than skipping ahead to another header; new admission can require a fresh TCP connection. Reservation refusals contribute to analysis-loss diagnostics without inventing packet loss or missing-event sequence ranges.

HTTP event mode rejects `--event-fallback-to-packets`. HTTPS content decryption and matched-session TLS-key delivery remain unavailable; nonempty `--tls-keylog` and `--tls-keylog-pipe` settings are rejected before startup.

### TLS Hunter (`hunt tls`) {#tls-hunter-hunt-tls}

Captures TLS handshakes for fingerprint analysis (JA3/JA3S/JA4).

TLS event mode (`--forward-mode events`) reconstructs complete native hellos before applying SNI or JA3/JA3S/JA4 selection. It supports TCP splits, handshakes spanning TLS records and several hellos in one record or TCP payload. The configured `--tls-port` values govern both capture and this dedicated event profile; each completed hello is selected separately.

TLS event selection uses bytes from complete physical capture records. A shortened observation can still contribute to connection summaries. A later fully captured retransmission can supply the needed TLS bytes.

Pending TLS event framing uses the existing shared `events.reassembly.max_retained_bytes` allowance and connection bounds. A capture-policy generation change resets pending interpretation, so earlier bytes cannot supply a later generation’s positive match. Missing, conflicting or refused bytes cannot establish hello fields.

Dedicated `hunt tls` packet mode reconstructs split and coalesced hellos and forwards each selected original packet once, preserving its bytes, lengths, timestamps and source identity. Originals wait in capture order until every message owner is resolved, including shared TLS record headers and an incomplete successor message. Native framing requires an observed SYN; midstream data can forward only through independently captured IP or explicit no-filter authority.

Each message owner needs a surviving captured SNI or JA3/JA3S/JA4 match, unless original-local IP or explicit no-filter policy independently selects that original. Alternatives within one owner are combined, while every owner must remain selected. Flat inherited filter IDs contain only IDs common to every owner. Captured predicate lifetimes are checked again at producer admission and sealing; newly added or re-added rules cannot select older bytes. Final policy rejection remains distinct from analysis failure and packet loss.

Native TLS packet retention shares `events.reassembly.max_retained_bytes` (default 64 MiB) across original bytes, provenance, ownership graphs, selection proofs, reassembly pages and parser state. It uses the existing 100,000-session and five-minute idle bounds, with a combined 1 MiB application-retention limit per connection across both directions. The aggregate byte allowance is shared, not a separate allowance for each namespace or connection. It includes reusable bounded namespace workspace; totals below the native reservation minimum are rejected before startup. No new resource defaults are introduced.

Typed TLS packet metadata is published only when one original contains exactly one complete validated hello; split or coalesced originals remain flow-only. The generic `hunt` packet matcher still requires exactly one complete hello in its immediate payload. The shared framer also serves tap and processor event analysis. Original-contribution packet selection is available in dedicated `hunt tls` and `tap tls`.

The dedicated TLS event profile uses the `tls-completed-selection-v2` fingerprint. It requires fully captured physical records for TLS hello selection. Drain pending events from the earlier generic or version 1 dedicated TLS profile with their original build and configuration before switching. The new profile preserves pending records and refuses to resume them. After draining, the directory can start a fresh producer session.

TLS hunter on multiple ports:

<!-- i18n:skip -->

```bash
sudo lc hunt tls --no-filter-policy allow --processor processor:55555 -i eth0 \
  --tls-port 443,8443 --tls-ca ca.crt
```

**TLS-specific flags**: `--tls-port` (default: 443).

### Email Hunter (`hunt email`) {#email-hunter-hunt-email}

Use `hunt email --protocol smtp --forward-mode events` to send selected SMTP transactions. The hunter reconstructs the message on the configured SMTP port and applies sender, recipient and subject filters after the server approves DATA. A subject split across TCP segments can match. Without the server’s approval, or after a successful STARTTLS upgrade, payload text cannot supply an SMTP subject. Local content filters still apply when a remote IP rule matches.

Dedicated SMTP event framing requires complete physical capture records. The `smtp-completed-selection-v2` profile binds reliable backlogs to its port and filter settings. Drain pending version 1 records with the previous build and configuration before switching, or use a separate spool.

Hunter email packet mode supports plaintext `smtp`, `pop3`, `imap` and `all`. SMTP remains the default with ports `25,587`; POP3 defaults to `110` and IMAP to `143`. Combined mode requires disjoint server ports and shares one aggregate mail buffer, worker budget and observation clock across all three protocols.

Native mail reconstruction keeps immutable capture-source facts and the separately checked VLAN/tunnel path in its session, assembler and failed-generation keys. Identical TCP tuples on different paths cannot supply each other’s SMTP DATA bytes, POP3 terminators or IMAP tagged approvals. Same-path traffic retains normal completion and selection. Session and failed-generation identity storage remains charged to the existing shared mail limits.

Remote email-address selectors match the completed SMTP envelope sender and every recipient; subject selectors match the unfolded Subject header. Remote email and per-packet IP matches combine with OR, and local content filters must also match. The default empty-policy behavior is deny; `--no-filter-policy allow` permits an explicitly empty remote policy. Rules added or re-added after a contribution was captured cannot select its historical bytes. Selection is checked again at producer admission and batch sealing.

POP3 packet mode (`--protocol pop3`, default port `110`) selects completed `RETR` and `TOP` responses. Address selectors use a valid single `Sender` address, otherwise a single `From` address, and every valid `To`, `Cc` and `Bcc` recipient; subject selectors use the unfolded Subject header. Original command and response packets share the existing mail ownership and selection limits. Incomplete or refused retrievals cannot supply message-field matches. Successful `STLS` ends plaintext interpretation in both directions.

IMAP packet mode selects one complete, unambiguous `FETCH` full-message/header literal with captured closing syntax, or one checked `APPEND` message literal, only after its matching captured tagged `OK`. FETCH requires one positive 32-bit message number; `UID FETCH` requires the matching captured UID before the literal. Only a standalone full-message or header section is supported; ranges, sets, partial sections, multiple messages and extra requested attributes remain unavailable. Address and subject selectors use the same decoded header rules as POP3. Failed, incomplete, unsolicited or competing content cannot supply message-field matches. Captured successful `SELECT`/`EXAMINE` establishes mailbox context; mailbox atoms and quoted strings are supported, while mailbox literals remain unavailable. Pending or failed selection clears the prior mailbox context. Unavailable mailbox or command fields cannot match a local positive predicate. The command predicate uses `FETCH` (including `UID FETCH`) or `APPEND`. AUTH continuations remain control traffic. Successful `STARTTLS` ends plaintext interpretation in both directions.

Implicit TLS ports `465`, `993` and `995` are rejected. POP3, IMAP and `all` support packet forwarding only; event mode fails before startup. Local `--mailbox` and `--command` glob filters require `imap` or `all` and apply to completed IMAP messages. SMTP STARTTLS, POP3 STLS and IMAP STARTTLS ciphertext cannot satisfy plaintext content filters.

Finite reliable file capture drains native SMTP parsing before sealing delivery.
EOF does not complete an unfinished DATA transaction or authorize it through
message filters. Input corruption drains the accepted prefix and remains an
error; original bytes and capture timestamps are preserved.

Reliable SMTP packet forwarding preserves pending transactions across ordinary selector updates when capture restrictions stay unchanged. Retained originals require an uninterrupted matching rule. Changing the order of independently configured BPF alternatives or repeating one of them preserves the capture policy. Changing a restriction or signed capture authority starts a new capture generation. Event forwarding and mixed learned/RADIUS capture keep their existing policy boundaries.

Native SMTP retention follows the supplied effective replay high-water,
including known Go-zero and pre-year-one times. The private TCP expiry clock
uses that retention time while forwarding keeps original bytes and physical
timestamps. A known zero timestamp cannot bypass failed-generation freshness
checks. Paused replay does not age from wall-clock cleanup. After raw input
drains, the final valid high-water, including an excluded tail, expires stale
mail before native EOF finalization; progress never manufactures a completed
message or selection authority.

Original packets, selection evidence and ownership metadata count against the configured mail session and aggregate buffer limits. One captured original may belong to several SMTP transactions. The hunter waits for complete byte classification and, when selecting through message fields, requires at least one matching remote rule for every transaction sharing the original. Any local positive content filter must also match every transaction. Originals are never sliced or duplicated. Shared originals carry flow metadata only; inherited filter IDs identify rules matching the whole original, using the intersection across transactions rather than their union. Captured final replies remain bound to their native transaction without widening selection authority for earlier bytes.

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

Independent per-packet IP selection or an explicitly allowed empty remote policy may publish a fully classified original before its messages complete, provided no local positive content filter applies. Control, unavailable and encrypted bytes require independent packet selection. Queued selection proofs remain charged against the buffer limits until producer sealing or discard; ownership evidence needed by pending transactions remains charged after an independently selected original is published.

An admitted short capture with a checked outer IP layer and an unavailable TCP view can still retain its exact original through independent IP selection or an explicitly allowed empty policy. This requires no mandatory local content selector. The record carries no mail fields and does not enter a mail stream.

SMTP-only email hunter with sender filtering:

<!-- i18n:skip -->

```bash
sudo lc hunt email --no-filter-policy allow --processor processor:55555 -i eth0 \
  --protocol smtp --sender "*@suspicious.com" --tls-ca ca.crt
```

**Email-specific flags**: `--protocol` (`smtp`, `pop3`, `imap` or `all`), `--smtp-port` (default `25,587`), `--pop3-port` (default `110`), `--imap-port` (default `143`), `--sender`, `--recipient`, `--subject`, `--keywords`, `--mailbox`, `--command`, `--capture-body`, `--max-body-size`. Mailbox/command filters require `imap` or `all`. Body previews require explicit capture enablement; keywords never enable capture implicitly. The hunter preview byte limit must be from `1` through `2147483647` (default `65536`); zero is rejected. Settings resolve CLI, exact `LIPPYCAT_HUNTER_EMAIL_*` environment variables, YAML `hunter.email`, then defaults.

### RADIUS Hunter (`hunt radius`) {#radius-hunter-hunt-radius}

Native hunter and tap RADIUS association keeps supplied capture-source facts and the checked VLAN/tunnel path separate from displayed source labels. Identical endpoint tuples and identifiers from different files, capture epochs, interfaces or paths cannot inherit request attribution. Explicit incomplete or contradictory native context permits direct message matching without request/response inheritance. All sources share the existing transaction and byte limits; these local namespaces add no capture-origin authority.

Live hunter and tap capture use elapsed local time to expire incomplete IP datagrams and RADIUS request associations. A jump in the packet timestamps cannot extend a transaction or cause a fragment to expire early. RADIUS output keeps the physical request and response timestamps. File replay uses the capture timeline for expiry.

Captures visible UDP RADIUS authentication and accounting traffic, applies
exact identity criteria at the edge, and forwards selected packets and their
validated observation and provenance metadata to the processor. Routine display
and structured-log projections redact credential-bearing attributes:

<!-- i18n:skip -->

```bash
sudo lc hunt radius --no-filter-policy allow --processor processor:55555 -i mirror0 \
  --radius-username 'alice@example.test' --tls-ca ca.crt
```

For hunt and tap, explicit local BPF restrictions and remote BPF policy also constrain RADIUS capture; the RADIUS service-port predicate does not bypass either restriction. Include both request and response directions and every service port needed for transaction correlation in those restrictions. A BPF match controls capture admission and never establishes subscriber identity or grants application selection.

Dedicated RADIUS event forwarding uses the configured UDP ports, complete-group selection and bounded request association. When local RADIUS criteria are configured, an event requires a complete match to the local group or a separate managed RADIUS group. A uniquely associated response can inherit a current request match.

Reliable event spools bind this selection profile and its configuration. The new profile preserves and refuses pending records from the previous event analysis profile. Use a new spool directory to start the new profile. Review pending records before any replay using the old configuration.

The five RADIUS resource limits (`max_candidates`, `max_per_key`, `max_suppression_keys`, `candidate_bytes`, `total_bytes`) accept native integers or unsigned decimal text through their existing flags, `LIPPYCAT_RADIUS_*` environment variables and YAML keys. Quoted leading zeros remain decimal: `"010"` means ten. Signs, base prefixes, fractional values, booleans, nulls and overflow are rejected; existing positive bounds and the total-above-candidate relationship still apply. Hunter validates the complete RADIUS configuration before debug startup and uses that same checked candidate at runtime.

The RADIUS subcommand shares its port, identity, scope, and bounded-correlation
flags with `sniff radius` and `tap radius`. See
[RADIUS capture and POI](../part5-advanced/radius.md) for the complete flag table
and distributed deployment constraints.

## Resilience and Flow Control {#resilience-and-flow-control}

Hunters are designed to survive network disruptions and processor outages.

Reliable raw delivery accepts an exact repeat of the most recently committed signed batch or loss receipt in the current stream. Repeats do not grant custody again or clear newer outstanding work.

### Flow Control {#flow-control}

The processor sends flow control signals to hunters via heartbeat responses:

| State      | Meaning                     | Hunter Response              |
| ---------- | --------------------------- | ---------------------------- |
| `CONTINUE` | Normal operation            | Send at full rate            |
| `SLOW`     | Processor queue 30-70% full | Space data send admissions   |
| `PAUSE`    | Processor queue >90% full   | Pause data sending, buffer locally |
| `RESUME`   | Queue below threshold       | Resume normal operation      |

Flow control is based on the processor's PCAP write queue utilization. Slow TUI clients do not trigger flow control — they receive selective packet drops instead.

`--slow-interval-ms` sets the minimum spacing between data-batch send admissions during `SLOW` (default: 100 milliseconds). The first admission without prior send history is immediate; subsequent admissions use the last actual admission time, without an idle timer burst. `CONTINUE` and `RESUME` remove the delay; `PAUSE` blocks data admission, and returning to `SLOW` retains the deadline. Packet and event forwarding preserve this timing across reconnects within the running hunter. Pacing waits end on cancellation; event loss-only records bypass the SLOW data timer.

Reliable raw packet loss reports bypass both PAUSE and the SLOW data timer after readiness, including losses recorded while data admission is already blocked. Loss reports and their signed receipts leave the last data admission and forwarded-packet count unchanged.

With `event_stream_registration_version` set to `1`, each ordinary event stream presents the generation issued at registration. The sender waits for confirmation before offering a retained batch. When a registration is replaced, an old stream or a delayed `Open` can return `ABORTED`. The sender retries under a fresh registration. With version `0`, an updated receiver binds the stream to the registration current when `Open` arrives. A delayed legacy request can therefore bind to a replacement with the same peer and profile.

Event producers and processor relays negotiate `loss_report_version: 1` during registration. This enables `ReportEventLosses` to carry an immutable original loss-only batch while `PAUSE` blocks ordinary event sending, even with earlier payload retained. Its receipt acknowledges only that report: it advances no ordinary batch/event frontier or cumulative ACK and removes no sender spool record. The original carrier remains pending and is sent unchanged in ordinary order after `RESUME`; only an ordinary cumulative ACK retires it. Reports do not release data admission or reset its `SLOW` timer. Peers selecting version `0` retain ordered loss delivery and provide no independent loss progress through `PAUSE`.

### Automatic Reconnection {#automatic-reconnection}

Reopening live hunter capture clears DNS and RADIUS correlation from the previous capture generation even if the wall clock moved backward. A queued record stamped with the old capture epoch cannot establish correlation in the new one. During a clock rollback, a record without an epoch cannot establish that it belongs to the reopened source.

When the connection to the processor is lost, the hunter reconnects automatically:

| Attempt | Backoff | Total Time |
| ------- | ------- | ---------- |
| 1       | 1s      | 1s         |
| 2       | 2s      | 3s         |
| 3       | 4s      | 7s         |
| 4       | 8s      | 15s        |
| 5       | 16s     | 31s        |
| 6       | 32s     | 63s        |
| 7-10    | 60s     | ~5 minutes |

During reconnection, packet capture continues. Regular and SIP-priority input
lanes are bounded separately, followed by a bounded merged-output lane. The SIP
lane automatically matches `--buffer-size` unless `--sip-buffer-size` is set to
a positive override. Larger queues add burst headroom and memory use; they do
not make sustained overload lossless.

### Retained capture input bytes {#retained-capture-input-bytes}

Hunter and tap each have a shared capture input budget of `67108864` bytes by default. Set it with `--capture-payload-bytes`, the role’s environment variable (`LIPPYCAT_HUNTER_CAPTURE_PAYLOAD_BYTES` or `LIPPYCAT_TAP_CAPTURE_PAYLOAD_BYTES`), or YAML (`hunter.capture_payload_bytes` or `tap.capture_payload_bytes`), in that order of precedence. Enter a positive unsigned 64-bit decimal byte count. Invalid values stop startup before capture or storage opens. In the typed hunter and tap configuration, zero selects the default. A standalone shared packet buffer keeps its legacy unbounded behavior when the byte limit is omitted.

A hunter owns one forwarding queue payload pool across capture and connection generations. Its default is `67108864` bytes. Set a positive `hunter.forwarding_payload_bytes` in YAML or `LIPPYCAT_HUNTER_FORWARDING_PAYLOAD_BYTES` in the environment. The environment takes precedence. An explicit zero is rejected. Zero in the typed API selects the default. The pool covers queued capture input, merger output, collector, incomplete batch, reconnect-persistent memory queue and sender. It includes original and analysis bytes, full-packet RADIUS bytes, encoded metadata, retained filter IDs, detached selection proofs and decoded RADIUS metadata. Best-effort overflow replay also includes its retained source IDs and interface names. Shared or overlapping backing counts once while queue owners overlap. Protocol parser buffers, serialization and encryption scratch, and durable storage have independent owners. Process RSS is a separate measurement. The capture input limit and its regular and SIP shares also apply.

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

Regular input may occupy at most `floor(3 × total / 4)` bytes, while SIP-priority input may use the whole shared pool. A SIP packet routed or demoted to the regular lane uses the regular share. Each reserved input keeps one byte reservation while waiting for a lane, through its input lane and the merger’s pending handoff; entering the merged output releases that input reservation. Oversized input cannot be admitted. Existing packet-slot capacities still apply. Buffer snapshots report actual input usage and limits in bytes separately from packet-slot occupancy. Before byte admission, a blocked caller still owns its current record outside the pool. This budget does not bound backend read buffers, unadmitted caller records, merged output, downstream collectors, reassembly state, kernel buffers or total process memory.

### Disk Overflow Buffer {#disk-overflow-buffer}

In best-effort packet mode, the legacy disk overflow buffer is available to every hunter protocol. Reliable raw delivery rejects this buffer and uses its own retained store; the event spool remains separate.

Best-effort memory and disk queues retain the original local selecting lifetimes until final send admission. Revoked IDs are removed; a packet with no surviving original alternative is discarded. Equivalent renewals preserve selection, but removing and re-adding a rule cannot restore old evidence. Signed capture grants and the configured SIP-all source policy retain their separate authority checks. Reliable committed records keep their immutable receipt and replay contract.

Ordinary processor-selected RTP in either queue must still resolve to the same active media rule at send admission. Removal, expiry, an ambiguous match or a replaced processor control session can invalidate the queued selection. Its lifetime evidence stays with the hunter process.

For learned diagnostic media, the hunter and tap retain a local record of the rule lifetime that selected each queued packet. Removing and restoring an identical rule cannot release an earlier packet. A direct filter that stayed active can still select the original packet on its own.

A packet selected by learned capture can carry a call ID only while the same call has unique ownership of the media endpoint. If another call claims the endpoint before handoff, the hunter or tap clears the call ID and inherited filter IDs. A still-valid diagnostic observation or independent direct match can pass without claiming either call.

Queued SIP signalling and RTP selected by an ordinary processor media rule require that rule to stay active until handoff. A renewal of the same selection preserves queued packets. Removing the rule and restoring it with the same ID ends the earlier selection. A SIP message with a surviving direct match can still pass with that filter ID.

The best-effort overflow buffer belongs to its current process owner. Startup discards earlier batch files; this buffer does not provide restart recovery. Replay requires the original local admission sidecar, bound to the exact stored bytes and packet count. Missing or changed ordinary selection evidence fails closed. Use the separate reliable packet or event stores for their documented restart guarantees.

For the disk directory, an explicit `--disk-buffer-dir` overrides `LIPPYCAT_HUNTER_DISK_BUFFER_DIR`, then selected YAML `hunter.disk_buffer.dir`, then `/var/tmp/lippycat-buffer`. The selected value must be a nonempty string without a NUL byte. Spaces in paths are preserved; values are not trimmed. A selected wrong type, empty string or NUL byte is rejected before debug listeners, stores or capture start. A valid higher-priority value can override an invalid lower-priority value.

For extended disconnections (hours, days), enable the disk overflow buffer:

<!-- i18n:skip -->

```bash
sudo lc hunt --processor processor:55555 -i eth0 \
  --disk-buffer --disk-buffer-max-mb 2048 --tls-ca ca.crt
```

When the memory queue fills, newer batches overflow to disk. The sender drains older memory batches before the disk backlog. A full disk buffer refuses new batches rather than deleting admitted ones.

- `--disk-buffer` — enable disk overflow
- `--disk-buffer-dir` — buffer directory (default: `/var/tmp/lippycat-buffer`)
- `--disk-buffer-max-mb` — maximum disk usage in binary MiB (default: 1024; `0` selects 1024)

### Circuit Breaker {#circuit-breaker}

When the processor is down for an extended period, the circuit breaker prevents connection thrashing:

- Opens after 5 consecutive connection failures
- Waits 30 seconds before allowing retry
- Half-open state: allows limited test connections before full recovery

See [Hunter Resource Settings](../appendices/config-reference.md#hunter-resource-settings) for flag, environment, and YAML sources, strict integer syntax, units, and automatic values.

## Performance Tuning {#performance-tuning}

### Capture Buffer Pressure {#capture-buffer-pressure}

Use the per-lane length and capacity gauges to identify whether the regular,
SIP-priority, or merged-output lane is saturated. Interpret the SIP counters as
successive outcomes:

| Counter                        | Meaning                                                                                                            |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------ |
| `sip_priority_classified`      | Packets recognized and routed through the SIP-priority path, including packets later demoted or finally dropped.   |
| `capture_buffer_sip_demotions` | Classified SIP packets retained in the regular lane after the priority lane filled. Demotions are not packet loss. |
| `capture_buffer_sip_drops`     | Classified SIP packets rejected by both input lanes and therefore lost.                                            |

Persistent growth in the output lane points to downstream processing or
forwarding throughput rather than an input-capacity problem alone.

### Batch Configuration {#batch-configuration}

Batching controls how packets are aggregated before sending. Larger batches reduce gRPC overhead but increase latency:

For low-latency, real-time monitoring:

<!-- i18n:skip -->

```bash
sudo lc hunt --processor processor:55555 -i eth0 \
  --batch-size 16 --batch-timeout 50 --tls-ca ca.crt
```

For high-throughput bulk capture:

<!-- i18n:skip -->

```bash
sudo lc hunt --processor processor:55555 -i eth0 \
  --batch-size 256 --batch-timeout 500 --tls-ca ca.crt
```

For the balanced default profile:

<!-- i18n:skip -->

```bash
sudo lc hunt --processor processor:55555 -i eth0 \
  --batch-size 64 --batch-timeout 100 --tls-ca ca.crt
```

| Profile         | Batch Size | Timeout    | Use Case               |
| --------------- | ---------- | ---------- | ---------------------- |
| Low latency     | 16-32      | 50-100ms   | Real-time analysis     |
| Balanced        | 64-128     | 100-200ms  | General monitoring     |
| High throughput | 256-512    | 500-1000ms | Bulk capture, archival |

### GPU Acceleration {#gpu-acceleration}

These flags are available in CUDA builds. In all builds, generic and VoIP hunters also accept `hunter.voip_filter.enabled`, `hunter.voip_filter.gpu_backend` and `hunter.voip_filter.gpu_batch_size` in the configuration file; `cpu-simd` works without CUDA. Other protocol subcommands reject explicit `hunter.voip_filter` settings.

Backend names must be `auto`, `cuda`, `opencl` or `cpu-simd`; invalid names and malformed settings fail before startup resources are opened. A valid backend that is unavailable at runtime retains CPU fallback. Interface names and TLS roots and certificate-key pairs are also checked before startup; device availability is checked when capture activates.

Enable GPU-accelerated VoIP pattern matching at the edge:

To auto-detect the best backend:

<!-- i18n:skip -->

```bash
sudo lc hunt --processor processor:55555 -i eth0 \
  --enable-voip-filter --gpu-backend auto --tls-ca ca.crt
```

To request CUDA on NVIDIA GPUs:

<!-- i18n:skip -->

```bash
sudo lc hunt --processor processor:55555 -i eth0 \
  --enable-voip-filter --gpu-backend cuda --gpu-batch-size 200 --tls-ca ca.crt
```

To use CPU SIMD without requiring a GPU:

<!-- i18n:skip -->

```bash
sudo lc hunt --processor processor:55555 -i eth0 \
  --enable-voip-filter --gpu-backend cpu-simd --tls-ca ca.crt
```

GPU acceleration is most valuable at high packet rates (>10,000 pps) with many concurrent SIP calls. See [Chapter 14: Performance](../part5-advanced/performance.md) for benchmarks.

### BPF Filter Optimization {#bpf-filter-optimization}

For VoIP hunters on TCP-heavy networks, use BPF flags to skip TCP traffic and focus on SIP/RTP:

To restrict capture to a specific SIP port:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor processor:55555 -i eth0 \
  --sip-port 5060 --tls-ca ca.crt
```

To restrict both the SIP port and RTP range:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor processor:55555 -i eth0 \
  --sip-port 5060 --rtp-port-range 10000-20000 --tls-ca ca.crt
```

Use `hunt voip --udp-only --forward-mode events` for UDP-only live capture or file replay. The hunter rechecks each unfragmented UDP packet before sending a connection summary for selected SIP or RTP. VoIP event forwarding requires exclusive event delivery.

For fragmented UDP, ordinary VoIP event forwarding requires `matched` signalling and `local` media. This applies to both UDP-only and TCP-capable profiles. In native live capture and finite file replay, the capture filters must admit every IPv4 or IPv6 fragment of the datagram. The hunter analyzes the complete UDP datagram once if it independently matches selection. The connection summary counts the verified original packets, their total IP bytes and the UDP payload bytes. It reports the earliest and latest capture times when every fragment has a timestamp. A fragmented datagram selected solely through an existing call association cannot produce an event.

For live capture, `hunt voip -i eth0 --forward-mode events` supports TCP SIP connection summaries on named interfaces with native Ethernet capture. For file replay, use `hunt voip --read-file capture.pcap --forward-mode events`. Both modes count complete unfragmented originals and complete IPv4 or IPv6 Ethernet fragment groups that reconstruct verified TCP segments. Capture filters must admit every contributing fragment. Both modes require ordinary `matched` signalling and `local` media. Each counted record must contribute to exactly one directly selected SIP message. The summary uses physical packet counts, IP and TCP payload bytes, and capture times.

The ordinary UDP-only event profile now uses version 2. Live and finite TCP-capable event profiles each use version 3 and have distinct spool policies. Before upgrading an affected profile, drain pending events with the previous binary and its configuration, or choose a separate spool for the new profile. Pending events retain their original profile. Packet forwarding and signed custody profiles keep their existing versions.

With SMS keyword filtering and signalling enabled, a dependent SIP reply contributes to connection summaries only while the original multipart match remains valid and before its deadline. A conflicting retransmission ends that match. Before upgrading an affected reliable event profile, drain pending records with the previous binary and configuration or use a separate spool.

For live capture and file replay, `hunt voip` uses `voip.call_expiration_time` to expire inactive calls. This applies to packet and event forwarding, including UDP-only capture. Set a positive Go duration with a unit, such as `90s` or `5m`. The hunter rejects an explicit zero. `LIPPYCAT_VOIP_CALL_EXPIRATION_TIME` overrides the selected YAML value, which can also be written as `hunter.voip.call_expiration_time`. On omission, the hunter uses the active VoIP profile. The balanced profile uses `5m`.

For `hunt voip`, `--tcp-sip-idle-timeout` overrides `LIPPYCAT_VOIP_TCP_SIP_IDLE_TIMEOUT`, then YAML `voip.tcp_sip_idle_timeout`. Omitted or zero values use the existing `120s` default. Positive text requires an explicit Go duration unit, such as `30s`; native YAML integer zero is also accepted. Nulls, booleans, floats, nonzero unitless numbers, negative spellings, overflow and nonzero values that truncate below one nanosecond are rejected before debug, capture or network startup. A valid higher-priority value can override an invalid lower-priority value. The resolved timeout reaches the SIP TCP stream factory; initial no-byte timers, state-specific timeouts and established-SIP retention keep their existing behavior.

For `hunt voip`, set the TCP SIP stream limit with `--tcp-max-streams`, the environment variable `LIPPYCAT_VOIP_MAX_STREAMS`, or YAML `voip.max_streams`, in that order of precedence. Use an unsigned decimal count. An explicit zero overrides a file limit and allows unlimited streams.

VoIP capture controls resolve explicit flags, then exact environment variables, then YAML under `hunter.voip`, then defaults. Environment suffixes after `LIPPYCAT_HUNTER_VOIP_` are `UDP_ONLY`, `SIP_PORTS`, `RTP_PORT_RANGES`, `SIGNALLING_POLICY` and `MEDIA_POLICY`; the corresponding YAML keys use lowercase suffixes. Defaults remain `false`, empty port strings, `matched` signalling and `local` media.

Explicit false and empty port strings replace lower-priority settings. Empty policy strings retain the default policy. Boolean text must be a full `true` or `false` word; YAML booleans may also use native boolean values. Port and policy settings must be strings. Null, numeric, list and object values are rejected before capture, storage or network startup. A valid higher-priority value can override a malformed lower-priority value.

### Pattern Matching Algorithm {#pattern-matching-algorithm}

All hunter commands resolve `LIPPYCAT_VOIP_PATTERN_ALGORITHM`, then YAML `voip.pattern_algorithm`, then `auto`. For `hunt voip`, `--pattern-algorithm` overrides those sources. Only the native strings `auto`, `linear` and `aho-corasick` are accepted. Invalid values are rejected before debug, capture, storage or network startup; valid higher-priority values can override malformed lower-priority values. The selected algorithm configures the CPU SIP user, phone and SIP URI matchers with or without acceleration and survives policy replacement.

Every hunter command rejects explicit `LIPPYCAT_VOIP_PATTERN_BUFFER_MB` and `voip.pattern_buffer_mb` settings; `hunt voip` also rejects explicit `--pattern-buffer-mb`. This includes the old default `64`, because pattern-memory budget enforcement is not implemented. Omit this setting; the legacy omitted default does not enforce a memory bound. Sniff and tap pattern controls retain their current behavior.

To auto-select Aho-Corasick for 100 or more patterns and linear matching otherwise:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor processor:55555 -i eth0 \
  --pattern-algorithm auto --tls-ca ca.crt
```

To force Aho-Corasick for smaller filter sets:

<!-- i18n:skip -->

```bash
sudo lc hunt voip --processor processor:55555 -i eth0 \
  --pattern-algorithm aho-corasick --tls-ca ca.crt
```

Application-filter attribution includes every matching rule ID for overlapping exact IP and CIDR rules, distinct phone rules sharing or overlapping suffixes, and multiple TLS fingerprint rules with the same value. An ID appears once even when both endpoints or repeated headers match. Each packet is evaluated against one stable policy snapshot, so a concurrent replacement cannot mix rule generations.

## Configuration File {#configuration-file}

Hunter settings can be set in YAML. See [Configuration File Locations](../appendices/config-reference.md#configuration-file-locations) for effective-user home discovery and selected-file errors.

Hunter raw-packet destination, receipt-certificate and spool text fields require strings; key references require typed objects and a list of prior keys. Nulls, scalar conversions and NUL-containing text fail before debug startup. Best-effort delivery rejects receipt/spool controls, including exhaustion policy and all key references. Reliable private storage forbids encryption references, including a legacy key ID; encrypted storage validates the active/prior IDs, paths, duplicates, four-prior-key bound and legacy membership before reading any key file. Existing limits and formats remain unchanged; certificate and key-material verification still occur during initialization.

Hunter `filter_policy` values are checked before debug listeners, stores or capture open. Text fields require strings; `sync_interval` accepts a unit-bearing duration string or integer nanoseconds, with zero retaining the five-second shared-policy default. Nulls, booleans, fractional numbers and malformed nested key references are rejected without printing their values. Hunters reject authority signing keys and replicas, and LI-owned policy requires `startup: wait`. Certificate loading, stored-policy verification and capture authorization still occur during their existing initialization steps.

Hunter credentials use `--api-key`, `LIPPYCAT_HUNTER_API_KEY`, or `hunter.api_key`, in that precedence order. See [API Key Authentication](../part5-advanced/security.md#api-key-authentication) for validation and transport requirements.

<!-- i18n:skip -->

```yaml
hunter:
  processor_addr: "processor.example.com:55555"
  id: "edge-hunter-01"
  interfaces:
    - eth0
    - eth1
  bpf_filter: "port 5060 or portrange 10000-20000"
  buffer_size: 10000
  batch_size: 64
  batch_timeout_ms: 100
  batch_queue_size: 1000

  voip:
    udp_only: false
    sip_ports: "5060"
    rtp_port_ranges: "10000-32768"

  tls:
    cert_file: "/etc/lippycat/certs/hunter.crt"
    key_file: "/etc/lippycat/certs/hunter.key"
    ca_file: "/etc/lippycat/certs/ca.crt"
```

Flag values take precedence over config file values.

Processor protocol enrichment keeps separate correlation state for known capture scopes and for live versus historical traffic. The configured flow, detection cache and SIP endpoint pair limits apply across these scopes together. At capacity, new retained state is refused without evicting valid sibling scope state. Replay expiry follows the processing order and capture high-water time, including accepted opaque records and backward timestamps. Known capture identities survive reconnect; legacy traffic without an epoch stays isolated to its local stream owner. Unknown physical source facts remain unknown. Shutting down one processor releases only its own enrichment state.
