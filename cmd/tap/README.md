# Tap Command - Standalone Capture Mode

The `tap` command runs lippycat in standalone mode, combining local packet capture with full processor capabilities on a single machine.

## Overview

Tap mode is ideal for single-machine deployments where you want the full power of the processor without the distributed hunter/processor architecture. It:

- Captures packets from local network interfaces (like hunters)
- Provides management gRPC API for TUI connections (like processors)
- Writes PCAP files (unified, per-call, auto-rotating)
- Supports upstream forwarding in hierarchical mode
- No separate hunter/processor required

Live capture with a BPF restriction requires a named Linux Ethernet or loopback interface that can install the complete policy in the kernel before receiving packets. Unsupported combinations return a startup or policy update error. [Live capture filtering](../../docs/manual/src/part3-distributed/processor-failover.md).

## Basic Usage

TLS is enabled by default. Use `--insecure` for local testing without TLS.

```bash
# Standalone capture on eth0 (insecure, local testing only)
sudo lc tap --no-filter-policy allow --interface eth0 --insecure

# With TLS for TUI connections (secure, production)
sudo lc tap --no-filter-policy allow -i eth0 --tls-cert server.crt --tls-key server.key

# With auto-rotating PCAP writing (insecure, local testing)
sudo lc tap --no-filter-policy allow -i eth0 --auto-rotate-pcap --auto-rotate-pcap-dir /var/pcaps --insecure

# Hierarchical mode (forward to central processor)
sudo lc tap --no-filter-policy allow -i eth0 --processor central-processor:55555 --tls-ca ca.crt
```

## Capture Selection and Snaplen

Tap also defaults to `--no-filter-policy deny`. For intentional broad capture without applicable managed filters, set `--no-filter-policy allow`, `LIPPYCAT_TAP_NO_FILTER_POLICY=allow`, or YAML `tap.no_filter_policy: allow`. Tap selects an explicit flag first, then the environment, then the selected YAML, and validates the value before startup. Active selectors and explicit protocol/BPF restrictions still apply. Disabled filters and rules targeted to another exact source ID cannot grant selection; conflicting duplicate IDs and unsupported active selectors are rejected.

GPU flags are available in CUDA builds. In all builds, generic and VoIP tap commands also accept `tap.voip_filter.enabled`, `tap.voip_filter.gpu_backend` and `tap.voip_filter.gpu_batch_size` in the configuration file; `cpu-simd` works without CUDA. Other protocol subcommands reject explicit `tap.voip_filter` settings. Backend names must be `auto`, `cuda`, `opencl` or `cpu-simd`; invalid names and malformed settings fail before debug listeners, stores or capture start. Valid but unavailable backends retain CPU fallback. Live interface names are checked early; device availability remains a capture activation check.

For generic and VoIP capture, use the environment prefix `LIPPYCAT_HUNTER_VOIP_FILTER_` or `LIPPYCAT_TAP_VOIP_FILTER_` with `ENABLED`, `GPU_BACKEND` or `GPU_BATCH_SIZE`. An explicit CUDA flag takes precedence over the environment, followed by the configuration file and the default. Use `true` or `false` for enablement and unsigned decimal digits for the batch size. For example, `010` selects ten and `0` overrides a file value.

Tap combines applicable remote BPF rules with OR and intersects that result with local capture restrictions. An IP-only application policy may add an IP capture hint as a further restriction. Mixed policies containing SIP, RADIUS or other application selectors omit that IP hint so traffic selected by those rules remains visible. Capture hints never bypass explicit BPF restrictions or grant application selection authority.

Tap preflights live BPF policy changes with each configured device’s IPv4 netmask and local name resolution before changing stored policy or draining the old producer. This opens no receiving handles and rejects reported netmask or name-resolution failures. Live-only BPF extensions remain deferred to actual installation; this indeterminate result can also hide a malformed suffix. Custom capture providers and configurations without device names retain context-dependent deferral; startup still requires capture sources. Unknown actual link types use a provisional catalog, and successful preflight does not guarantee later source installation or atomic rollback.

Tap prepares the complete replacement application policy before draining the old producer, then publishes that same prepared candidate once at the application boundary. Preparation failure preserves the active matchers and selection lifetimes. If publication succeeds but source continuation or cleanup fails, tap retains the published application and target policy and blocks packet admission until owner reconciliation. Retrying the same policy preserves those selection lifetimes. Managed filter storage can already have committed before application preparation fails; complete capture, producer and durable-store rollback remains unavailable.

`--snaplen` sets captured bytes per packet for hunt and tap (default: `262144`; accepted range: `1..1048576`). Hunter configuration uses `hunter.capture.snaplen` or `LIPPYCAT_HUNTER_CAPTURE_SNAPLEN`; tap uses `tap.capture.snaplen` or `LIPPYCAT_TAP_CAPTURE_SNAPLEN`. Explicit flags override the documented environment variable, YAML, then the default. CLI, environment and quoted YAML counts require decimal digits without signs or whitespace; native YAML values must be integers. Zero, fractions, units and overflow are rejected. Startup reports requested and effective snaplen for each source. Unsupported requests or backend clamping fail startup and close the capture generation.

Programmatic capture options retain `0` as omission, preserving the backend or file-header default. Shared sniff/watch live capture keeps its existing `65535` default when no snaplen is requested. PCAP output headers accommodate the format's unsigned 32-bit record capacity; writers preserve packet bytes and captured/original lengths, and reject invalid or unrepresentable records before writing. An explicit writer `Config.Snaplen` remains a smaller enforced output bound; output never silently truncates a record to fit it.

New PCAP files preserve nanosecond capture timestamps. Existing files are not rewritten.

## Ordered File Input

Repeat `--read-file PATH` to select ordered file input, or set `tap.offline.files` to a YAML list. Each flag argument is a literal path: commas are part of the filename, not separators. A selected list replaces lower-priority lists and preserves duplicates.

`LIPPYCAT_TAP_OFFLINE_FILES` accepts one CSV record; quote paths containing commas. Explicit flags override this environment variable, then YAML. For example, the YAML list `files: ["one.pcap", "segment,2.pcapng.gz", "one.pcap"]` reads the first file twice.

Up to the configured number of file arguments (default `1024`) are read sequentially in the supplied order on each pass, including repeated paths; timestamps do not reorder records. Supported PCAP, PCAPNG and gzip inputs use bounded readers and cancellable backpressure. By default, one unpaced pass runs without live-capture privileges.

Use `--replay-count N` for exactly `N` complete passes over the selected file list, including the first pass. The default is `1`; file input is required. Counts must be integers from `1` to `4294967295`. CLI and environment values use unsigned decimal digits without whitespace or units; YAML requires an integer or the same decimal string. Configuration uses `tap.offline.repeat_count` or `LIPPYCAT_TAP_OFFLINE_REPEAT_COUNT`; explicit flags override environment, YAML and the default.

Before another pass starts, accepted packets and native protocol output settle through the selected local or receiver custody boundary. Inputs are revalidated, capture analysis and replay clocks start fresh, and configured pacing restarts from the new pass. Cumulative counters, current filters and authorization deadlines remain run-owned: repetition neither renews authority nor rewrites original timestamps. A source failure drains the accepted prefix and ends the run; a settlement failure prevents the next pass. Only the final pass publishes final completion status.

Tap keeps the same local processor, source, filters and output sinks across passes. Native parser and call lifetimes are recreated; displayed SIP Call-ID values stay unchanged while per-call outputs distinguish the separate lifetimes. All offline tap input remains unavailable with upstream forwarding.

LI supports repeated tap file input. Each pass has separate SIP/RTP media state. The first pass performs normal SIP logical call correlation; later passes only reuse retained decisions for the original Call-ID. A missing or expired decision uses a deterministic standalone Call-ID hash without creating correlation records, learning new evidence or extending correlation deadlines.

Accepted LI output and deferred callbacks settle before the next pass starts. Task authorization, revocation, destination checks and original delivery deadlines remain in force. RADIUS requests and their uniquely associated replies share a CIN within a pass; a new capture epoch identifies a separate exchange without extending its original request lifetime. Repetition does not reactivate tasks or renew logical call evidence.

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

Local RADIUS capture uses the same elapsed-time clock as the live capture source. A response can inherit request attribution only before the transaction deadline. The reported first-seen time still comes from the original request packet.

With live RTP admission enabled, hunter and tap use the capture source’s elapsed time to expire pending SDP evidence, including a reliable SIP provisional response waiting for PRACK. Repeated acknowledgements have the same time limit. Capture timestamps, authorization checks and retirement of an old call keep their own timing.

For locally captured TCP, UDP, ICMPv4 and ICMPv6, connection summaries and flow UIDs use the source’s elapsed time for idle expiry. A hardware timestamp jump on another flow cannot split the connection or rotate its UID. Summary timestamps and durations still come from the captured packets. Transported packets and file replay use their own timelines.

When a call times out or is evicted, tap stops assigning newly captured RTP to that call while its PCAP finishes writing. A new call can receive media on the reused endpoint when it is the only eligible owner. Calls completed by SIP BYE retain their trailing-media grace period.

With the `conn` log stream enabled, tap records selected RTP as UDP flows. The connection summary includes the captured endpoint addresses and ports, packet counts and IP byte counts in each direction. When the endpoint is reused after the flow idle timeout, the new flow gets a separate UID.

File input suppresses omitted live interface, snaplen and promiscuous-mode defaults. Explicit live settings conflict with files, including `--interface any`, an explicit snaplen or promiscuous value, and `--pcap-buffer-size`, even at their defaults. Live eBPF admission cannot be combined with file input.

Tap file input supports local processing and output. EOF joins protocol finalizers and local processing before exit; a later corrupt record preserves the accepted prefix and returns an error. File input with `--processor` or configured upstream processors is currently rejected because legacy upstream delivery cannot preserve replay provenance.

```bash
lc tap --read-file one.pcap --read-file "segment,2.pcapng.gz" \
  --no-filter-policy allow --write-file combined.pcap --insecure
```

`--insecure` in this local example disables TLS on the tap management listener; it is not required for reading files.

## Managed Filter Storage

All tap protocols inherit `--filter-file`, `--filter-store-mode=auto|yaml|encrypted`,
`--filter-store-key-file`, `--filter-store-key-id`, and repeatable
`--filter-store-read-key=id=path`. `auto` uses YAML when LI is disabled and encrypted
storage when LI is enabled; explicit YAML mode with LI enabled is rejected.
The default path is `~/.config/lippycat/filters.yaml` or `filters.enc` according to
the effective mode. Encrypted stores require an active raw 32-byte key file and
an existing initialized store; use `lc migrate filter-store` with the node stopped.
YAML mode rejects key settings. Prior key IDs must be unique, with at most four.

```yaml
tap:
  filter_file: "" # Leave empty to select the mode-dependent default.
  filter_store:
    mode: auto
    key_file: ""
    key_id: ""
    read_keys: [] # For example: [old=/etc/lippycat/keys/filters-old.key]
```

Precedence is CLI, environment, YAML, then defaults. Environment names are
`LIPPYCAT_TAP_FILTER_FILE` and
`LIPPYCAT_TAP_FILTER_STORE_{MODE,KEY_FILE,KEY_ID,READ_KEYS}`. `READ_KEYS` accepts one
CSV record of `id=path` entries; quote entries containing commas. Explicit empty
values clear lower-priority settings; an empty path/mode selects runtime defaults
and an empty read-key list clears prior keys. Startup never converts plaintext
automatically.

### Upgrading an LI-enabled tap

1. Stop tap before migrating its managed filter store. Convert existing YAML
   with `lc migrate filter-store --source-format yaml` or use `--init` for a new
   empty store. Supply the destination and active key references described in
   [offline migration](../migrate/README.md#offline-store-migration-and-key-rotation).
   Preserve the original YAML when migrating to a new path.
2. Verify the upgraded service's effective `--filter-file`, filter store mode
   and key references using the precedence above. With LI enabled, `auto`
   selects encrypted storage. An explicitly configured path still applies and
   must point to the initialized encrypted store.
3. If the tap uses persisted LI administrative state, check the configured ADMF
   endpoint and `--li-admf-sync-on-startup` (`tap.li.admf_sync_on_startup`).
   The switch defaults to enabled and requires a configured ADMF client to
   start a sync. Check `li_startup_sync` in `lc show status -P <tap-address>`
   with the service's usual TLS options. Tap capture readiness and persisted
   task recovery are separate. Pending or retryable recovery can leave tasks
   disarmed, including after a partial snapshot. A terminal unsupported
   response requires X1 provisioning of the unconfirmed tasks. See
   [ADMF startup recovery](../../docs/LI_INTEGRATION.md#admf-startup-recovery).
4. Keep the existing X2 and X3 delivery settings during the upgrade unless
   the receiver has been verified with generated records for each format you
   plan to enable. Check its handling of earlier queued bytes alongside new
   output, as described in [LI delivery encoding](#li-delivery-encoding).

## Structured Protocol Logs

Tap uses the same normalized event and file-log pipeline as `process`. Enable it
on the parent command (flags are inherited by protocol subcommands):

```bash
sudo lc tap http --no-filter-policy allow -i eth0 --insecure \
  --log-dir /var/log/lippycat \
  --log-streams conn,http,files
```

Logging is off by default and writes Zeek-style TSV by default; use
`--log-format json` for JSONL. When tap forwards upstream, the default
`--log-emit-stage terminal` suppresses local logs. Use `all` only when both edge
and terminal observations are intentional.

See [Structured Protocol Logs](../../docs/STRUCTURED_LOGS.md) for schemas,
rotation, extraction limits, completeness semantics, and privacy guidance.

SSH initial-handshake metadata is available with `--log-streams conn,ssh` and
in Events. Complete KEXINIT and proven endpoint roles produce HASSH/HASSHServer;
partial observations retain an explicit reason without a fabricated hash. See
[SSH observations](../../docs/SSH.md) for fields, bounds and shared policy flags.

The default seven streams remain `conn,dns,ssl,http,smtp,files,radius`. Opt in to
`dhcp,ntp,known_hosts,known_services` with `--log-streams`. DHCP/NTP preserve one
record per accepted message. Inventory events are enabled by default for all
observed eligible unicast hosts and services. Optionally restrict subjects with
`--inventory-local-cidrs`, or disable inventory with `--inventory=false`. Ports
and cached labels alone never establish a service. Records appear as soon as
required packet evidence is available and are bounded by the retention window
and global/per-scope state caps. See the
[network observation guide](../../docs/manual/src/part5-advanced/structured-protocol-logs.md#network-observations)
for evidence, privacy, configuration, and old-peer behavior.

In live hunter and tap event analysis, the local capture clock controls how long a DHCP or NTP request can match a reply and when the same host or service can appear in inventory again. A reply timestamped before its request cannot establish a match. At the configured deadline the association expires. Events retain the physical capture times. Packets received from another node and packets read from a file advance separate clocks.

During file replay, an accepted DNS query starts its response window at the furthest capture time the pass has reached. The same clock governs how long a reused transaction ID remains ambiguous. An ambiguous response has no measured RTT. A uniquely matched response uses the original query and response timestamps to calculate RTT.

File replay measures connection and TCP reassembly inactivity from the furthest capture time the pass has reached. For example, with a ten-second idle timeout, a connection starts at second 0 and another flow advances the pass to second 8. An accepted segment from the first connection arrives next with timestamp 5. The connection is still available at second 16. Events keep the packets’ recorded times.

Inventory enablement controls active event analysis; it does not request an
additional log stream. The YAML off switch is `events.inventory.enabled: false`.
Inventory CIDRs filter observed subjects, not capture or other analysis work.

## Commands

Tap reports successful startup after every configured local source has activated. The virtual hunter shows `WARNING` while capture is inactive or waiting for policy and `HEALTHY` when the current generation is active and policy allows processing.

### `lc tap` - General Standalone Capture

Captures selected packets and provides processor capabilities. Use `--no-filter-policy allow` for broad capture when no applicable managed filters exist.

### `lc tap voip` - VoIP Standalone Capture

VoIP-optimized capture with SIP/RTP analysis, per-call PCAP writing enabled by default.

```bash
# VoIP capture with SIP user filtering
sudo lc tap voip --no-filter-policy allow --interface eth0 --sip-user alicent --insecure

# UDP-only VoIP capture (bypass TCP reassembly)
sudo lc tap voip --no-filter-policy allow -i eth0 --udp-only --sip-port 5060 --insecure

# High-performance VoIP capture
sudo lc tap voip --no-filter-policy allow -i eth0 --tcp-performance-mode high_performance --insecure

# Limit active buffered TCP SIP connections
sudo lc tap voip --no-filter-policy allow -i eth0 --tcp-max-streams 2000 --insecure
```

An active `conn` log in ordinary VoIP tap can count whole original TCP segments that contributed to eligible selected SIP messages when no PCAP output is configured.

`--sip-user` supplies a local SIP user/phone restriction for completed UDP and reassembled TCP messages. It checks `From`, `To` and `P-Asserted-Identity`, supports comma-separated wildcard patterns, and uses the existing phone-number normalization. A matching call can retain local eligibility only within its scoped call lifetime; unrelated or ambiguous media cannot borrow it. Managed selection and authorization still apply. `--no-filter-policy allow` permits standalone selection when no managed filters exist; a local user does not override the default `deny` policy. `--signalling-policy all` also remains subject to this local restriction.

The local user setting resolves explicit `--sip-user` (or deprecated `--sipuser`), then `LIPPYCAT_TAP_VOIP_SIP_USER`, then selected YAML `tap.voip.sip_user` (legacy `tap.voip.sipuser`), then an empty default. An explicit empty string clears the lower-precedence user setting. Conflicting aliases at the same source are rejected; the two CLI aliases cannot be supplied together. Settings are validated and detached before startup, and separate tap runs do not share a surveillance list.

`--tcp-max-streams` sets `voip.max_streams` (default `0`, unlimited). A positive
value caps active buffered TCP SIP connections; both directions share one slot.
When the cap is reached, new connections or fully idle rearm attempts are
rejected and their SIP data is discarded. Discarded connections can still
occupy reassembly pool entries until they close or are flushed, so this does
not cap pool entries or total process memory. A negative value is invalid.
Use an unsigned decimal count. The flag overrides `LIPPYCAT_VOIP_MAX_STREAMS`, then YAML `voip.max_streams`. An explicit zero overrides a lower limit.

The TCP SIP connection limit is shared across all observation domains and reassembly shards in one capture run. Both directions use one slot. When the limit is reached, new connections are refused and can retry after an existing connection releases its slot.

For live capture, `--tcp-sip-idle-timeout` sets how long a buffered TCP SIP reader waits for more bytes after receiving data. The flag overrides `LIPPYCAT_VOIP_TCP_SIP_IDLE_TIMEOUT`, then YAML `voip.tcp_sip_idle_timeout`. Omission or zero selects 120 seconds. Use a Go duration such as `30s` for a positive value. The initial no-data timer and established-call retention have separate rules. File replay uses recorded time for parser retention.

### `lc tap dns` - DNS Standalone Capture

DNS-optimized capture with tunneling detection and alerting.

Dedicated `tap dns` selects validated UDP messages and reconstructed split or coalesced TCP messages, delivering each selected original once in capture order without changing its bytes, lengths, timestamps or source identity. Every message owner sharing an original must remain selected; alternatives are grouped per owner and flat inherited IDs include only IDs common to every owner. Captured management-rule lifetimes are rechecked at admission and final sealing. Native TCP framing requires an observed SYN; midstream data needs independently captured IP or explicit no-filter authority.

In `tap dns`, local `--domain` and `--domains-file` patterns form one family of alternatives. Every completed owner must match at least one local pattern as well as management selection; IP or no-filter authority cannot bypass this requirement for midstream, opaque or unresolved data. Local matches use only validated wire question names, answer owner names and CNAME targets, never names inferred by query correlation. Without local patterns, independent IP and explicit no-filter selection retain their usual behavior. Unavailable UDP source identity disables query correlation but does not prevent validated wire-domain selection; ordinary capture supplies source identity.

Native `tap dns` retention shares `events.reassembly.max_retained_bytes` (default 64 MiB) across originals, provenance, framing, correlation and selection proofs, with the existing 100,000-session bound. Query correlation retains its existing pending-query and byte sublimits inside that total. Expiry uses the resolved DNS query-correlation age. Reusable bounded namespace workspace is precharged; totals below the native reservation minimum fail before startup. Replay expiry follows capture-time high-water progress and EOF, and each replay pass starts with fresh native DNS state after pending work drains.

Native DNS, HTTP, TLS and email tap report `prequeue_boundary_refused_packet_products` for initial selection refusals at the retained packet publisher. The count uses the source counter epoch in sealed batch statistics and virtual hunter status. It is independent of the legacy drop total.

DNS settings use explicit flags, then `LIPPYCAT_TAP_DNS_PORTS`, `LIPPYCAT_TAP_DNS_UDP_ONLY`, `LIPPYCAT_TAP_DNS_DOMAIN_PATTERN` and `LIPPYCAT_TAP_DNS_DOMAINS_FILE`, then YAML `tap.dns.ports`, `tap.dns.udp_only`, `tap.dns.domain_pattern` and `tap.dns.domains_file`. Ports default to `53` and require a string of distinct comma-separated decimal ports from 1 through 65535, including in YAML; explicitly empty ports are invalid. UDP-only defaults to false and requires a boolean. An explicit false or empty local selector overrides lower-priority values for that setting only. A selected nonempty domains-file path must provide at least one valid pattern; it is loaded once before debug or runtime startup into an immutable snapshot.

Explicit canonical DNS analysis ports must agree with the dedicated capture ports: use `--dns-analysis-ports`, `LIPPYCAT_EVENTS_DNS_PORTS` or YAML `events.dns.ports` as a nonempty list of decimal port strings, such as `["53", "5353"]` in YAML. The legacy tunneling switch uses `--detect-tunneling`, `LIPPYCAT_DNS_DETECT_TUNNELING` or `dns.detect_tunneling` (default true). Explicit canonical `--dns-notices`, `LIPPYCAT_EVENTS_DNS_NOTICES` or `events.dns.notices` takes precedence over that legacy enablement; canonical false suppresses notices even when the legacy switch is true. Within each setting, explicit flags override its environment variable, then YAML, then the default.

The native source enriches each completed DNS message once before positive selection. Canonical notices are emitted only by processor analysis, avoiding duplicate source notices. Missing, conflicting or malformed bytes cannot establish domain matches; normal nonmatches and final policy rejection remain distinct from analysis failure and packet loss. These guarantees apply to dedicated DNS capture.

```bash
# DNS capture with tunneling detection
sudo lc tap dns --no-filter-policy allow --interface eth0 --insecure

# DNS capture with custom ports
sudo lc tap dns --no-filter-policy allow -i eth0 --dns-port 53,5353 --udp-only --insecure

# DNS capture with tunneling alerts
sudo lc tap dns --no-filter-policy allow -i eth0 \
  --tunneling-command 'echo "ALERT: %domain% score=%score%" >> /var/log/tunneling.log' \
  --tunneling-threshold 0.7 \
  --tunneling-debounce 5m \
  --insecure
```

### `lc tap email` - Email Standalone Capture

Native plaintext SMTP, POP3 and IMAP packet capture shares one bounded mail store and worker budget. The default protocol is `all`; plaintext ports default to SMTP `25,587`, IMAP `143` and POP3 `110`. Implicit TLS ports `465`, `993` and `995` are rejected. Successful SMTP STARTTLS, POP3 STLS or IMAP STARTTLS ends plaintext interpretation; ciphertext cannot satisfy content filters.

With `tap email --protocol=smtp`, a local content selector, configured event forwarding or structured logs, and packet deduplication disabled, a selected complete DATA transfer can produce an SMTP event even when its accepted `354` reply shares a TCP original with unselected control traffic. The event uses the terminating byte’s capture time and the accepted SMTP sender and recipients. The usual MIME limits and file metadata policy apply. Packet deduplication and a separately configured log body preview that requires different capture limits use the accepted raw packet path.

Mail reassembly page capacity and saved source-context backing consume the same session and aggregate byte allowances as native readers or retained originals. The allowance is shared across SMTP, POP3 and IMAP, both directions and all sessions of one owner. Page storage is reserved before copying; a saved context is charged once while any page retains it, and bytes return after consumption, integrity refusal or joined shutdown. Reassembly page-count limits still apply. The byte limit can therefore refuse queued or read-ahead data even when captured-original bytes alone would fit; raw PCAP output and independent selection keep their existing rules. These are logical active-retention bounds, not Go heap or RSS measurements.

Local address, sender, recipient, subject and keyword filters use completed message facts. Configured filter groups are conjunctive; patterns within a group are alternatives. IMAP `--mailbox` and `--command` require `imap` or `all`; supported message commands are `FETCH` (including `UID FETCH`) and `APPEND`, not POP3 commands. A selected IMAP message needs an unambiguous supported literal and its captured tagged `OK`; mailbox context requires a captured successful `SELECT` or `EXAMINE`. Incomplete, conflicting or unavailable fields cannot satisfy a positive selector.

Selected output preserves each whole original's bytes, lengths, timestamps and capture order. Configured local positive filters must hold for every message sharing an original. Original-local IP or explicit no-filter permission remains an alternative to completed management field matches; neither bypasses configured local selectors. Completed management field selection needs a captured, still-current selecting alternative for every contributing message. Pending original bytes, ownership and selection proofs stay charged until publication or discard. EOF joins pending work; each replay pass and capture-policy rearm starts fresh native mail state, so another file or lifetime cannot complete an earlier prefix. Replay expiry follows capture-time high-water progress.

An admitted short capture with a checked outer IP layer and an unavailable TCP view can still retain its exact original through independent IP selection or an explicitly allowed empty policy. This requires no mandatory local content selector. The record carries no mail fields and does not enter a mail stream.

Canonical structured email events and file analysis remain SMTP-only. Explicit SMTP capture ports also establish canonical analysis roles on custom ports, and completed SMTP events apply the same local selectors. Native POP3/IMAP packet selection does not add POP3/IMAP structured event streams.

```bash
# Email capture (all protocols)
sudo lc tap email --no-filter-policy allow --interface eth0 --insecure

# SMTP only
sudo lc tap email --no-filter-policy allow -i eth0 --protocol smtp --insecure

# IMAP only with mailbox filtering
sudo lc tap email --no-filter-policy allow -i eth0 --protocol imap --mailbox "INBOX" --insecure

# Filter by sender/recipient
sudo lc tap email --no-filter-policy allow -i eth0 --sender "*@suspicious.com" --insecure
sudo lc tap email --no-filter-policy allow -i eth0 --recipient "admin@*" --insecure

# Email capture with auto-rotating PCAP
sudo lc tap email --no-filter-policy allow -i eth0 \
  --auto-rotate-pcap \
  --auto-rotate-pcap-dir /var/email/pcaps \
  --insecure
```

### `lc tap http` - HTTP Standalone Capture

HTTP packet-mode reader queues, pipe pumps, comparison ranges and chunk descriptors share the existing HTTP byte allowance across directions and capture sources. Reservations precede copying or allocation and remain until the last reader or pump reference ends, including after an integrity failure. A metadata-only refusal stops the affected generation without evicting another source. Copied reader payload is charged once; configured defaults and limits are unchanged.

HTTP capture with bounded native message reconstruction and content filtering.

Dedicated `tap http` reconstructs complete split and coalesced TCP messages and delivers each selected original once in capture order, preserving bytes, lengths, timestamps and source identity. Every message sharing an original must satisfy local content filters and current management selection. Remote alternatives remain grouped per message; flat inherited IDs contain only IDs common to every owner. Independent IP or explicit no-filter selection may forward unavailable HTTP payload only without local content filters. Captured predicate lifetimes are checked again at admission and final sealing.

Native HTTP field selection requires complete physical capture records. An independent raw packet match can still retain a short record when no local content filter must match.

With a local HTTP content selector, configured event forwarding or structured logs, and packet deduplication disabled, a complete selected request can produce an event even when its original contains another request that PCAP selection rejects. The event keeps the capture time of its final byte. Accepted raw responses still supply response fields and file observations. Structured logs join requests and responses with the same connection identity. Dedup-enabled capture and analysis started only by a remote subscriber use the accepted raw packet path.

Local HTTP filter categories are conjunctive; patterns within a category are alternatives. Body keyword matching requires `--capture-body` and examines only the bounded body preview (default 65536 bytes); URL, query-string and User-Agent keyword matches remain available without body capture. Selection waits for complete framing, including chunks and trailers. EOF drains pending work; each replay pass recreates native framing state, and live policy boundaries join the old parser before admitting a fresh generation.

```bash
# HTTP capture
sudo lc tap http --no-filter-policy allow --interface eth0 --insecure

# Filter by host
sudo lc tap http --no-filter-policy allow -i eth0 --host "*.example.com" --insecure

# Filter by path
sudo lc tap http --no-filter-policy allow -i eth0 --path "/api/*" --insecure

# Filter by method
sudo lc tap http --no-filter-policy allow -i eth0 --method "POST,PUT,DELETE" --insecure

# HTTP capture with auto-rotating PCAP
sudo lc tap http --no-filter-policy allow -i eth0 \
  --auto-rotate-pcap \
  --auto-rotate-pcap-dir /var/http/pcaps \
  --insecure
```

### `lc tap tls` - TLS Standalone Capture

TLS-optimized capture with fingerprint analysis and SNI filtering.

Dedicated `tap tls` reconstructs split and coalesced hellos and delivers each selected original once in capture order, preserving its bytes, lengths, timestamps and source identity. Every message sharing an original must remain selected, including shared TLS record headers and an unresolved successor. Captured management-rule alternatives are grouped per message; flat inherited IDs contain only IDs common to every owner. Current authority is checked at admission and final sealing. Native framing requires an observed SYN; midstream data needs independent IP or explicit no-filter authority.

With a local SNI selector, configured event forwarding or structured logs, and packet deduplication disabled, a complete selected ClientHello can produce an event even when its TCP original also contains an unselected hello. PCAP still needs selection for every message in that original. The event uses the TLS record’s physical completion time and counts its observed ClientHello and ECH offer once. Positive SNI selection uses the captured outer name. Dedup-enabled and unfiltered TLS capture use accepted originals for canonical TLS analysis.

Local `--sni` and `--sni-file` patterns form one family of alternatives: every completed message owner must match at least one configured pattern, in addition to management selection. IP or no-filter authority cannot bypass this local requirement, including for midstream, opaque or unresolved data. Management rules can also select JA3, JA3S and JA4; no local fingerprint flags are added. With no local SNI patterns, independent IP and explicit no-filter selection retain their usual behavior.

Native TLS packet retention shares `events.reassembly.max_retained_bytes` (default 64 MiB) across original bytes, provenance, ownership graphs, selection proofs, reassembly pages and parser state. It uses the existing 100,000-session and five-minute idle bounds, with a combined 1 MiB application-retention limit per connection across both directions. The aggregate byte allowance is shared, not a separate allowance for each namespace or connection. It includes reusable bounded namespace workspace; totals below the native reservation minimum are rejected before startup. No new resource defaults are introduced.

TLS settings use explicit flags, then `LIPPYCAT_TAP_TLS_PORTS`, `LIPPYCAT_TAP_TLS_SNI_PATTERN` and `LIPPYCAT_TAP_TLS_SNI_FILE`, then YAML `tap.tls.ports`, `tap.tls.sni_pattern` and `tap.tls.sni_file`. Ports default to `443` and require a string of distinct comma-separated decimal values from 1 through 65535, including in YAML; explicitly empty ports are invalid. An empty local selector disables only that source. A selected nonempty SNI-file path must provide at least one valid pattern. The file is loaded once before debug or runtime startup and retained as an immutable configuration snapshot; global TLS settings are unchanged.

At EOF, native TLS retires unresolved framing without inventing hello fields. Offline replay drains pending native work at each pass boundary and starts fresh TLS state for the next pass. These original-contribution guarantees apply to dedicated TLS capture.

Structured TLS logs and normalized events use the configured TLS ports. The analysis can reconstruct a complete hello from selected originals even when its TLS record header spans TCP segments. The event uses the capture time of the record that completes the hello.

```bash
# TLS capture
sudo lc tap tls --no-filter-policy allow --interface eth0 --insecure

# Filter by SNI pattern
sudo lc tap tls --no-filter-policy allow -i eth0 --sni "*.example.com" --insecure

# Multiple TLS ports
sudo lc tap tls --no-filter-policy allow -i eth0 --tls-port 443,8443 --insecure

# TLS capture with auto-rotating PCAP
sudo lc tap tls --no-filter-policy allow -i eth0 \
  --auto-rotate-pcap \
  --auto-rotate-pcap-dir /var/tls/pcaps \
  --insecure
```

## Command Flags

## Retained capture input bytes

Hunter and tap each have a shared capture input budget of `67108864` bytes by default. Set it with `--capture-payload-bytes`, the role’s environment variable (`LIPPYCAT_HUNTER_CAPTURE_PAYLOAD_BYTES` or `LIPPYCAT_TAP_CAPTURE_PAYLOAD_BYTES`), or YAML (`hunter.capture_payload_bytes` or `tap.capture_payload_bytes`), in that order of precedence. Enter a positive unsigned 64-bit decimal byte count. Invalid values stop startup before capture or storage opens. In the typed hunter and tap configuration, zero selects the default. A standalone shared packet buffer keeps its legacy unbounded behavior when the byte limit is omitted.

Regular input may occupy at most `floor(3 × total / 4)` bytes, while SIP-priority input may use the whole shared pool. A SIP packet routed or demoted to the regular lane uses the regular share. Each reserved input keeps one byte reservation while waiting for a lane, through its input lane and the merger’s pending handoff; entering the merged output releases that input reservation. Oversized input cannot be admitted. Existing packet-slot capacities still apply. Buffer snapshots report actual input usage and limits in bytes separately from packet-slot occupancy. Before byte admission, a blocked caller still owns its current record outside the pool. This budget does not bound backend read buffers, unadmitted caller records, merged output, downstream collectors, reassembly state, kernel buffers or total process memory.

Queue diagnostics use `packet_queues` version `2`. Forwarding reserved bytes are reported as separate backing intervals, disk replay credit and conservative scalar-preparation/metadata allowance (`metadata_bytes`, including measured zero). Readers also accept version `1`, whose reserved total contains only backing and credit and whose metadata field is absent. These overlapping owner observations are not heap/RSS measurements, packet loss or values to add across input and forwarding pools.

Tap uses a separate local-source queue payload limit of `67108864` bytes by default. Set `tap.forwarding_payload_bytes` or `LIPPYCAT_TAP_FORWARDING_PAYLOAD_BYTES` to a positive unsigned decimal byte count; environment overrides YAML, and explicit zero or malformed values fail before startup effects. One source-lifetime allowance covers capture, detection workers, current and published batches, and synchronous processor handoff. Shared packet storage is counted once. Live capture refuses admission at capacity; finite capture flushes partial batches and waits for consumers. If pinned raw and derived packet storage cannot fit together, finite capture returns a resource error while preserving earlier selected packets. Parser retention, downstream processor output queues, encoding scratch and total process memory are separate scopes. There is no dedicated CLI flag.

Before generic local analyzer metadata is encoded for forwarding, its encoded bytes, detached summary and Details strings, and logical descriptors reserve the same forwarding byte allowance. The encoded span then counts as shared backing; the remaining metadata allowance stays charged through the last consumer. Replacing metadata must fit both representations until the replacement succeeds. Configured byte pressure can therefore refuse a packet whose raw bytes alone would fit. Finite tap flushes partial batches and waits for consumers; when pinned raw data and metadata cannot coexist, it returns a resource error while preserving earlier selected packets. Input-dependent SMS retains metadata under the existing shared SIP retention owner; its encoded queue payload still counts in the forwarding pool. This is a logical active-retention bound; unrelated parser state, transport serialization/encryption scratch and process RSS remain separate.

For selected TCP SIP originals, the forwarding byte budget covers every retained physical TCP segment or IP fragment and the reconstructed SIP view. Shared backing bytes count once across pending products. File replay fails promptly if one selected product cannot fit alongside its current input record.

When ordinary `tap voip` retains complete TCP SIP originals for PCAP, the structured connection summary uses verified unfragmented records and verified IPv4 or IPv6 Ethernet fragment groups in file replay and on supported native Ethernet interfaces. Its counts, byte totals and timing reflect each contributing packet. Live contributors must remain within their original capture activation and current selection publication. The reconstructed SIP message still supplies call selection and call metadata.

Live `tap voip` can count verified IPv4 and IPv6 fragments in a local `conn` stream even with PCAP output disabled. This applies to ordinary capture with `matched` signalling, `local` media, and LI and LI handover disabled. The reassembled UDP datagram must pass ordinary selection directly, and the contributing fragments must come from the same capture handle and current capture policy. The summary records physical packet and IP byte totals, UDP payload bytes, and available capture timing. If a group retained only for connection accounting becomes unavailable, the tap uses its usual logical datagram accounting.

In version 2, `packet_queues.holdings_available` distinguishes measured no active owners from unavailable or older reports. Typed rows show held packet references and batch holdings in producer staging (partial batches and sealed batches awaiting admission or retirement), dequeued sending, reliable replay, receipt verification and native processing. Registry epochs identify role aggregates across current, candidate and retiring owners; owner counts and capacities come from the actual contributing instances. Missing capacities are unavailable, while explicit zero is measured zero. Copies may overlap within and between roles; these counts are neither unique original-packet counts nor byte totals. The shared forwarding reservation remains the unique backing, replay-credit and metadata allowance observation. These samples do not affect selection, custody or flow control.

Tap packet and batch settings accept strict decimal integers: `tap.buffer_size`, `tap.batch_size` and `tap.batch_timeout_ms` must be positive; `tap.sip_buffer_size: 0` retains automatic matching to the regular capacity. Their exact environment variables are `LIPPYCAT_TAP_BUFFER_SIZE`, `LIPPYCAT_TAP_BATCH_SIZE`, `LIPPYCAT_TAP_BATCH_TIMEOUT_MS` and `LIPPYCAT_TAP_SIP_BUFFER_SIZE`. Changed CLI flags override environment, then YAML and defaults. Malformed types, negative counts, duration overflow and unrepresentable allocations fail before capture, debug listeners or processor storage. The shared `pcap_buffer_size` key and `LIPPYCAT_PCAP_BUFFER_SIZE` keep the nonpositive default sentinel and the positive signed 32-bit backend bound. Typed source embeddings retain zero defaults; checked construction returns invalid resource errors before allocation.

### Capture Configuration

- `-i, --interface` - Network interfaces to capture (comma-separated, default: `any`)
- `--read-file` - Ordered file input; repeat once per literal path (conflicts with explicit live capture settings)
- `--replay-count` - Total file-list passes, including the first (default `1`; requires file input)
- `-f, --filter` - BPF filter expression
- `-p, --promisc` - Enable promiscuous mode
- `--pcap-buffer-size` - Requested kernel receive buffer in bytes (default 16 MiB)
- `-b, --buffer-size` - Packet buffer size (default: 10000)
- `--sip-buffer-size` - SIP priority-lane size (`0` automatically matches
  `--buffer-size`; default: `0`)
- `--sip-priority-promotion-max-flows` - Maximum bidirectional SIP scheduling
  promotions (positive integer, default: `4096`)
- `--sip-priority-promotion-idle-timeout` - Positive Go duration before an idle
  SIP scheduling promotion expires (default: `2m0s`)
- `--sip-priority-port-hints` - Enable configured cleartext-port scheduling hints
  (default: `false`)
- `--sip-priority-partial-prefix-hints` - Enable packet-local partial SIP-prefix
  scheduling hints (default: `false`)
- `--sip-priority-cleartext-ports` - Cleartext ports eligible for optional hints
  (comma-separated decimal ports, default: `5060`; explicit empty list disables
  port matches)
- `--batch-size` - Packets per batch (default: 100)
- `--batch-timeout` - Batch timeout in milliseconds (default: 100)
- `--esp-null` - Decapsulate ESP as NULL-encrypted using ESP trailer/SPI validation (off by default)
- `--esp-heuristic` - Decapsulate ESP by sniffing payload content for SIP (off by default)
- `--esp-icv-size` - ESP ICV size in bytes (0, 8, 12, 16; -1 = auto-detect). Requires `--esp-null`

See [live capture backends and receive buffers](../../docs/PERFORMANCE.md#live-capture-backends-and-receive-buffers)
and [capture and hunter heartbeats](../../docs/PERFORMANCE.md#capture-and-hunter-heartbeats)
to verify the active backend and interpret packet drops.

### Management Interface

- `-l, --listen` - Listen address for hunter and TUI connections (default: `:55555`)
- `-I, --id` - Unique tap identifier (default: hostname-tap)
- `--max-hunters` - Maximum concurrent hunter connections (default: 0, unlimited)
- `--max-subscribers` - Maximum concurrent TUI subscribers (default: 100, 0 = unlimited)
- `--event-allow-sensitive-fields` - Allow subscribers to request sensitive HTTP, SMTP, and file fields (default: false)
- `--event-allow-file-metadata` - Allow subscribers to request file metadata, never file content (default: false)

`--max-hunters` and `--max-subscribers` take precedence over `LIPPYCAT_TAP_MAX_HUNTERS` and `LIPPYCAT_TAP_MAX_SUBSCRIBERS`, then the selected YAML `tap.max_hunters` and `tap.max_subscribers`. Use unsigned decimal counts. Zero keeps ordinary connections unlimited. Invalid values fail before startup.

### Upstream Forwarding

- `-P, --processor` - Upstream processor address for hierarchical mode (host:port)
- `--processors` - Ordered upstream addresses (comma-separated; one active connection)
- `--processor-attempt-timeout` - Connection setup deadline (default: `10s`)
- `--processor-reconnect-attempts` - Active upstream retry count (default: `1`; `0` advances immediately)
- `--forward-mode` - `packets` (default) or normalized `events`, for upstream forwarding and TUI monitoring
- `--event-fallback-to-packets` - Permit fallback only in unbound `memory-only` event mode
- `--event-delivery-profile` - `reliable` (default) or `memory-only`
- `--event-destination-id` / `--event-trusted-cert` - Logical receiver and certificate pin (required for reliable events)
- `--event-spool-dir` - Recoverable upstream event spool directory
- `--event-spool-max-bytes` / `--event-spool-max-age` - Spool retention limits
- `--event-spool-exhaustion-policy` - `drop_oldest` (default) or `drop_new`
- `--event-ingress-profile` - Downstream event ingress: `memory-only` (default) or `reliable`
- `--event-ingress-destination-id` - Local logical receiver identity (required for reliable ingress)
- `--event-ingress-wal-dir` - Recoverable ingress WAL (required for reliable ingress)
- `--event-ingress-wal-max-bytes` - Ingress WAL limit (default: 1 GiB)
- `--event-ingress-max-batch-bytes` - Maximum accepted event batch (default and minimum: 4 MiB)

Tap resolves `--event-spool-dir`, `--event-ingress-wal-dir` and `--event-ingress-profile` before storage setup. Their environment variables are `LIPPYCAT_TAP_EVENTS_SPOOL_DIR`, `LIPPYCAT_TAP_EVENTS_INGRESS_WAL_DIR` and `LIPPYCAT_TAP_EVENTS_INGRESS_PROFILE`. An explicit flag takes precedence over its environment variable and the corresponding selected YAML value. Directory values must be strings. An empty path is allowed when unused. An active event upstream needs a spool directory, and reliable ingress needs a WAL directory.

Tap resolves the receiver byte limits from `--event-ingress-wal-max-bytes` and `--event-ingress-max-batch-bytes` first, then `LIPPYCAT_TAP_EVENTS_INGRESS_WAL_MAX_BYTES` and `LIPPYCAT_TAP_EVENTS_INGRESS_MAX_BATCH_BYTES`, then the corresponding `tap.events.ingress` keys in the selected YAML file. Use unsigned decimal counts. The WAL limit defaults to `1073741824` bytes (1 GiB), and zero selects that default. The batch limit defaults to `4194304` bytes (4 MiB), which is also its minimum. Invalid values stop startup before the debug listener or storage opens.

For the upstream event spool, `--event-spool-max-age` overrides `LIPPYCAT_TAP_EVENTS_SPOOL_MAX_AGE`, then `tap.events.spool.max_age` in the selected YAML file. The default is `24h`, and an explicit `0` means unlimited. Use a nonnegative Go duration such as `30m` or `2h`. Empty, invalid and nonzero values that round down to zero stop startup before the debug listener or storage opens.

`--event-spool-max-bytes` overrides `LIPPYCAT_TAP_EVENTS_SPOOL_MAX_BYTES`, then `tap.events.spool.max_bytes` in the selected YAML file. The default is `1073741824` bytes (1 GiB), and an explicit `0` means unlimited. Text values require unsigned decimal digits. Native YAML values must be nonnegative integers. Invalid values stop startup before the debug listener or storage opens.

Tap resolves upstream choices from the explicit flag, then its environment variable and the corresponding selected YAML key, then the default. The variables for `--forward-mode`, `--event-delivery-profile` and `--event-spool-exhaustion-policy` are `LIPPYCAT_TAP_FORWARD_MODE`, `LIPPYCAT_TAP_EVENTS_DELIVERY_PROFILE` and `LIPPYCAT_TAP_EVENTS_SPOOL_EXHAUSTION_POLICY`. Values are case-insensitive. The delivery profile accepts both `memory-only` and `memory_only`. Empty or invalid choices fail before debug or storage startup with a setting-specific diagnostic.

Tap packet fallback defaults to `false`. An explicit `--event-fallback-to-packets` or `--event-fallback-to-packets=false` overrides `LIPPYCAT_TAP_EVENTS_FALLBACK_TO_PACKETS`, then `tap.events.fallback_to_packets` in the selected YAML file. Fallback is available only for unbound `memory-only` event forwarding. Malformed boolean values fail before startup.

Packet mode preserves every upstream feature that requires raw bytes. Event
mode analyzes locally and sends normalized metadata without raw packet bytes or
file content. The upstream processor consequently cannot create PCAP evidence,
serve upstream packet views, inject packets into a virtual interface, or rerun
analysis from the original payload.

In packet mode, the TUI derives its Events view from received packets. In event
mode, tap analyzes for a configured upstream destination or a connected event
monitor and sends only events to monitors. `--forward-mode events` also applies
without `--processor`; analysis stops when the last event monitor disconnects
unless another configured output needs it. Explicit local structured logs can
also enable analysis. Without a forwarding destination, connected monitor, or
local output, tap counts captured packets but skips protocol parsing and batching. Monitoring
batches identify where analysis occurs so clients do not derive duplicate events
when a configured server output already produces them.

Unlike a hunter, a tap can retain packet evidence locally while forwarding
events. Unified, rotating, and per-call PCAP writers and their post-write hooks
remain local in event mode:

```bash
sudo lc tap --no-filter-policy allow -i eth0 -P central:55555 --forward-mode events \
  --auto-rotate-pcap --auto-rotate-pcap-dir /var/lib/lippycat/pcap \
  --event-spool-dir /var/lib/lippycat/event-spool \
  --event-destination-id central-events --event-trusted-cert central.crt \
  --tls-cert node.crt --tls-key node.key --tls-ca ca.crt
```

This is the recommended topology when the central site needs metadata but the
edge must preserve forensic evidence. Protect both PCAP and event spools with
least-privilege permissions, storage encryption, retention limits, and TLS or
mTLS in transit. Bound event modes reject packet fallback; only unbound
`memory-only` compatibility mode may explicitly permit it. Packet-only upstream
nodes remain compatible with the default packet
mode.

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

Tap upstream settings use `tap.events.destination_id` and `tap.events.trusted_cert`, or `LIPPYCAT_TAP_EVENTS_DESTINATION_ID` and `LIPPYCAT_TAP_EVENTS_TRUSTED_CERT`. The local receiver uses `tap.events.ingress.destination_id` or `LIPPYCAT_TAP_EVENTS_INGRESS_DESTINATION_ID`.

Explicit flags override the documented environment variables, then YAML, then defaults. Both sender binding settings default to empty and must be supplied together; receiver identity also defaults to empty.

#### Reliable upstream event spool operation

Event producers and processor relays negotiate `loss_report_version: 1` during registration. This enables `ReportEventLosses` to carry an immutable original loss-only batch while `PAUSE` blocks ordinary event sending, even with earlier payload retained. Its receipt acknowledges only that report: it advances no ordinary batch/event frontier or cumulative ACK and removes no sender spool record. The original carrier remains pending and is sent unchanged in ordinary order after `RESUME`; only an ordinary cumulative ACK retires it. Reports do not release data admission or reset its `SLOW` timer. Peers selecting version `0` retain ordered loss delivery and provide no independent loss progress through `PAUSE`.

Before an upgrade that changes the event analysis policy fingerprint, drain
pending records using the prior version and original configuration. Verify all
pending batches are acknowledged before stopping it. Incompatible pending records
block startup under the new policy. Preserve the spool and reopen it with the
prior version to finish delivery; records are never silently discarded or
reinterpreted during an upgrade.

Each encoded spool record payload is limited to 4 MiB by default, even when the
total logical spool limit is unlimited. The final record, including loss reports,
must satisfy the event transport's collection and range limits. Keep the
upstream processor's `--event-ingress-max-batch-bytes` at least as large as the
tap's record limit. Oversized events are rejected before record publication,
with exact loss coverage retained for bounded loss-only delivery when it cannot
fit a normal batch. If neither an event nor its exact loss report can be
persisted, reliable forwarding stops rather than acknowledging unrecorded loss.

Immutable record files are indexed by a versioned active-set manifest checkpoint
and a checksummed mutation journal. Those metadata files, not directory contents
by themselves, define pending delivery. Startup replays complete transactions,
ignores only an incomplete final journal append, and migrates only a completely
valid, unambiguous legacy directory. Corruption, missing referenced records,
unsafe manifest paths, mixed legacy sessions, and unsupported formats are
actionable startup failures; the tap leaves the evidence in place.

The upstream event spool root is owned exclusively by one process. Its versioned `destination-access.json` checkpoint binds the logical receiver, pinned authority and destination-access state across all producer sessions, including after child spools retire. The root and hashed node directories must belong to the effective user and have protected permissions such as `0700` or `0750`. Stop its owner before changing permissions or upgrading; keep the original binding when reopening it.

The reserved `!destination-access-format/!owner/manifest.json` guard makes older routers refuse startup before opening producer spools. Do not edit or delete the guard or checkpoint. Missing authority files in an initialized root, or incomplete bootstrap, stop startup; preserve or quarantine the complete directory unchanged for explicit recovery. Legacy child metadata is checked without mutation before recovery, and any persisted child block is inherited by the shared destination owner before routes start.

A destination block covers existing and new producer sessions: ordinary event admission and payload sending stop, while retained custody, valid receipts and bounded expiry/loss handling remain intact. Work admitted before the block may finish. Omitting settings or retiring a child spool does not clear a persisted block.

For `lc tap`, use `--event-destination-access enabled|blocked`, `tap.events.destination_access`, or `LIPPYCAT_TAP_EVENTS_DESTINATION_ACCESS`. Explicit use requires a configured event upstream, its logical destination and pinned authority, and a persistent event spool root; ineffective modes are rejected. The omitted default is `enabled`, which never clears a saved block.

An explicit `blocked` request takes effect before child routes start. An explicit `enabled` request can clear only the saved startup block, after verified TLS, the matching logical receiver and pinned authority, and an accepted event Open. This request applies once per router construction; it cannot automatically clear a later rejection or repeated block.

Only `Unauthenticated` or `PermissionDenied` returned by that same event stream after its destination headers and TLS binding have been verified cause a persisted block with the bounded reason `authentication_rejected` or `permission_denied`. The rejected channel is retired. Pre-header failures, status errors from other operations, network or TLS failures, and binding mismatches do not prove destination revocation.

These controls apply to processor and tap upstream events. Hunters also support [event and reliable raw-packet destination access](../hunt/README.md#raw-packet-destination-access). To deliberately remove retained upstream event payload, stop and join the tap, then use [`lc rm event-spool --upstream-root`](../rm/README.md#event-spool) with the original destination binding. It acquires the root and all children, commits a fresh shared block and exact child losses before deletion, and preserves identities, history and pending loss reports. Child transactions are separate; a partial failure leaves the root blocked for retry. Direct child purge is refused.

Give every tap instance its own spool directory. A commit whose final durability is
uncertain blocks sending, mutation, and garbage collection; stop the tap and
reopen the same directory so recovery can choose the visible complete state.
Do not delete files or reuse the affected sequence while uncertainty is
reported.

The configured spool byte limit counts logical pending records. Physical disk
use can be higher when a committed ACK or eviction leaves an unreferenced file
or temporary file after cleanup failure. These retryable orphans are not sent
again and do not become logically pending; startup and later safe mutations
retry cleanup. Monitor filesystem capacity separately. For startup failures,
stop any competing owner, preserve the whole directory, and use the reported
path and operation to repair permissions or restore the directory as one unit.
Move it aside and start empty only after explicitly accepting the undelivered
event range as loss.

### PCAP Writing

When a selected file-replay packet contains a group of original IP fragments, local unified, per-call and rotating PCAP output writes those physical records in input order within the group. Each record keeps its bytes, timestamp, captured length and original length. Selection uses the reconstructed datagram. The original records share a bounded allowance across both IP versions in each pass. A group that cannot be represented in classic PCAP produces an explicit error.

Ordinary VoIP file replay with local media selection uses the checked encapsulation path for SIP call selection and inherited RTP. Independent matches remain eligible on every path. SIP signalling in one IP family can select media in another when the checked path matches.

The SMS keyword filter also keeps multipart assembly, SIP replies and RP acknowledgments within the same checked encapsulation path during ordinary VoIP file replay. Parts of one message can match a keyword across segment boundaries on that path.

With local media selection and both LI and LI handover disabled, `lc tap voip` file replay writes original TCP records to unified and per-call PCAP when an independently selected SIP message is made entirely of complete captured segments that contain exactly that message. This applies to eligible Ethernet records and to raw IP from a single classic PCAP input. Classic PCAP uses one link type per file. The records keep their bytes, link type, timestamps, captured and original lengths in capture order. For unsupported framing, coalesced segments with neighboring message bytes, truncated captures, or inherited-only selection, PCAP contains a synthesized packet carrying only the selected SIP message. Analysis processes one reconstructed SIP message in either case.

Live `lc tap voip` also retains original TCP records in local unified and per-call PCAP when all configured sources support native Ethernet capture with kernel filtering, local media selection is active, and both LI and LI handover are disabled. The direct match must still be valid at handoff, and all complete TCP segments must come from the same capture handle in the current capture policy generation. If exact whole records are unavailable for an accepted SIP message, such as with coalesced segments, truncation, or inherited selection, PCAP writes a synthesized packet containing only the selected SIP message.

During Ethernet file replay, a complete TCP segment can come from IPv4 or IPv6 reassembly. All original records that contribute to a selected SIP message must belong to the same input file, including when a replay lists several files. Unified and per-call PCAP preserve those fragment records and any unfragmented contributors in capture order.

Live Ethernet capture also preserves original IPv4 and IPv6 fragments that contribute complete TCP segments. All records must come from the same capture handle and current capture policy generation. The kernel filter must admit every participating fragment.

Live `tap voip` uses the same local PCAP behavior for selected IPv4 and IPv6 datagrams that it reconstructs from fragments. All live interfaces share one allowance for retaining fragments. A group can reach PCAP output only when the capture reader observed all its members on the same handle under the same policy generation and that generation is still current at handoff. A policy change can discard an incomplete or queued group. Kernel capture filters must admit the contributing fragments for reconstruction to complete.

#### Unified PCAP

- `-w, --write-file` - Write all received packets to one PCAP file

#### Auto-Rotating PCAP

- `--auto-rotate-pcap` - Enable auto-rotating PCAP writing for non-VoIP traffic
- `--auto-rotate-pcap-dir` - Output directory (default: `./auto-rotate-pcaps`)
- `--auto-rotate-pcap-pattern` - Filename pattern (default: `{timestamp}.pcap`)
- `--auto-rotate-idle-timeout` - Close file after idle time (default: `30s`)
- `--auto-rotate-max-size` - Max file size before rotation (default: `100M`)

Tap resolves rotating PCAP settings from explicit flags, environment, then the selected YAML file. The environment prefix is `LIPPYCAT_TAP_AUTO_ROTATE_PCAP_` with suffixes `ENABLED`, `OUTPUT_DIR`, `FILE_PATTERN`, `IDLE_TIMEOUT`, and `MAX_SIZE`. DNS, HTTP, TLS, and email enable rotation by default. Generic, VoIP, and RADIUS capture require explicit enablement. An explicit `false` disables rotation for every profile. For an enabled writer, quote the size and nonnegative Go idle duration in YAML. Size accepts decimal bytes or a `K`, `M`, `G`, or `T` binary suffix. A size of `0` selects unlimited bytes per file. Tap rejects invalid values before opening debug listeners, capture, or output stores.

### Command Hooks

- `--pcap-command` - Command to execute when PCAP file closes (supports `%pcap%` placeholder)
- `--command-timeout` - Timeout for command execution (default: `30s`)
- `--command-concurrency` - Maximum concurrent command executions (default: `10`)

Tap resolves `--command-timeout` and `--command-concurrency` before startup. Explicit flags override `LIPPYCAT_TAP_COMMAND_TIMEOUT` and `LIPPYCAT_TAP_COMMAND_CONCURRENCY`, then the selected YAML values. Generic, VoIP, and RADIUS capture use these limits for configured PCAP and call hooks. DNS uses them for tunneling commands. Use a quoted Go duration in YAML for the timeout and a nonnegative decimal count for concurrency. Zero selects the default of 30 seconds or 10 concurrent executions, respectively.

```bash
# Compress PCAP files after writing
lc tap --no-filter-policy allow -i eth0 --auto-rotate-pcap --pcap-command 'gzip %pcap%' --insecure
```

### Virtual Interface

- `--virtual-interface` - Enable virtual network interface for packet injection
- `--vif-name` - Virtual interface name (default: `lc0`)
- `--vif-type` - Interface type: `tap` or `tun` (default: `tap`)
- `--vif-buffer-size` - Injection queue buffer size (default: 65536)
- `--vif-netns` - Network namespace for interface isolation
- `--vif-drop-privileges` - Drop privileges to specified user after interface creation

### Protocol Detection

Tap uses `--detect`, then `LIPPYCAT_TAP_ENABLE_DETECTION`, then the selected YAML `tap.enable_detection`, and defaults to `true`. Use `true` or `false`. The setting controls optional centralized classification and packet enrichment across all tap profiles. Native analyzers continue to process their configured protocols.

### TLS/Security

TLS is enabled by default unless insecure transport is explicitly enabled.

- `--tls-cert` - Path to server TLS certificate (required unless --insecure)
- `--tls-key` - Path to server TLS key (required unless --insecure)
- `--tls-ca` - Path to CA certificate for client verification
- `--tls-client-auth` - Require client certificate authentication
- `--api-key-auth` - Enable API key authentication
- `--insecure` - Allow insecure connections without TLS (NOT RECOMMENDED for production)

For tap debug settings, `--debug-listen` and `--debug-allow-non-loopback` override `LIPPYCAT_TAP_DEBUG_LISTEN` and `LIPPYCAT_TAP_DEBUG_ALLOW_NON_LOOPBACK`, then the selected YAML values. The address must be a string and the non-loopback option accepts `true` or `false`. An empty resolved address uses `LC_PPROF_ADDR` if set. Tap validates the selected values before opening the listener.

### VoIP-Specific Flags (tap voip only)

These flags are only available with the `lc tap voip` subcommand:

#### SIP Filtering

- `-u, --sip-user` - SIP user/phone to match (comma-separated, supports wildcards)
- `--udp-only` - Capture UDP only, bypass TCP SIP
- `--sip-port` - Restrict SIP capture to specific port(s)
- `--rtp-port-range` - Custom RTP port range(s)

Tap VoIP resolves `--udp-only`, `--sip-port`, and `--rtp-port-range` before opening debug listeners or capture. Explicit flags override `LIPPYCAT_TAP_VOIP_UDP_ONLY`, `LIPPYCAT_TAP_VOIP_SIP_PORTS`, and `LIPPYCAT_TAP_VOIP_RTP_PORT_RANGES`, respectively, then the matching `tap.voip` YAML settings. Use `true` or `false` for UDP-only mode and quoted comma-separated ports or ranges in YAML. Empty port or range strings clear lower-priority values. Regular capture and eBPF admission use the same validated settings.

Native `tap voip` uses `voip.call_expiration_time` for inactive call associations in live capture and file replay. Set a positive Go duration such as `90s`. `LIPPYCAT_VOIP_CALL_EXPIRATION_TIME` overrides the selected YAML value, which can also be written as `hunter.voip.call_expiration_time`. On omission, the native tap uses `30m`. This deadline is independent of the completion grace period and the per-call PCAP writer timeout.

#### Per-Call PCAP

- `--per-call-pcap` - Enable per-call PCAP writing (enabled by default for tap voip)
- `--per-call-pcap-dir` - Output directory (default: `./pcaps`)
- `--per-call-pcap-pattern` - Filename pattern (default: `{timestamp}_{callid}.pcap`)

`--sip-retry-window` (default `2m`) keeps an unanswered call open when a
matched `401`, `407`, `415`, `420`, `421`, `422`, `484`, `488`, or `503`
exhausts the observed INVITE attempts. A distinct INVITE from the same origin
can keep the call and its outputs if it passes current selection before the
deadline. These responses require a higher CSeq, except `503` also permits
the same CSeq on a new branch.

`--sip-diversion-window` applies after a matched `3xx`, `408`, `480`, `486`,
`487`, `500`, `504`, or `603` exhausts the observed INVITE attempts with
no active dialog. A currently selected INVITE can continue on a new branch at
the same or a higher CSeq. Zero or an unset value inherits the per-call PCAP
grace. A positive duration sets a separate deadline for diversion.
Set the same value with `tap.voip.sip_diversion_window` or `LIPPYCAT_TAP_VOIP_SIP_DIVERSION_WINDOW`.

A CANCEL request and its response leave the INVITE pending.

Other final INVITE failures terminate the attempt. During per-call PCAP grace,
the capture can retain retransmissions of the exact final response and its
matching negative ACK. The failed call releases media ownership immediately.
Older peers without transaction evidence use ordinary failure finalization.

After `401`, `407`, or `422`, an invalid same-CSeq retry and SIP linked to
that retry can qualify for X2 signaling through current, independent task
authorization within the original retry window. This leaves the call deadline,
per-call PCAP, and media ownership unchanged.

A matched BYE ends its dialog. After the last BYE, an exact answer to another
already pending fork can reopen the same call before the trailing-media grace
expires. An exact `401` or `407` to a BYE permits a retry on a new branch at
the next CSeq. The original BYE still sets the completion deadline. Duplicate
observations and BYE retries leave all existing deadlines in place.

Tap validates these durations before opening capture or output. The environment
variables for PCAP grace, duplicate-close TTL, and SIP retry are
`LIPPYCAT_TAP_PER_CALL_PCAP_GRACE_PERIOD`,
`LIPPYCAT_TAP_PER_CALL_PCAP_CLOSED_CALL_TTL` and
`LIPPYCAT_TAP_VOIP_SIP_RETRY_WINDOW`. Use Go durations such as `30s` for the
environment. An explicit flag takes precedence over the environment and YAML.
Nonpositive durations select the defaults of `5s`, `1h` and `2m` respectively.


After finalization, a distinct INVITE can start a new generation. Its media waits for an answered INVITE and a matching newly advertised SDP port. Reused prior-generation SDP ports, observed RTP port pairs, and observed SSRCs are conservatively rejected, even when legitimate. Post-restart ACK/BYE requires matching dialog tags. The rejections are counted in SIP retry telemetry. The writer idle timeout preserves the per-call PCAP through an active continuation window.

```bash
lc tap voip --no-filter-policy allow -i eth0 \
  --per-call-pcap \
  --per-call-pcap-dir /var/capture/calls \
  --per-call-pcap-pattern "{timestamp}_{callid}.pcap" \
  --insecure
```

**Output:**

```
20250123_143022_abc123_sip.pcap   # SIP signaling
20250123_143022_abc123_rtp.pcap   # RTP media
```

**Pattern Placeholders:**

- `{callid}` - SIP Call-ID
- `{from}` - SIP From user
- `{to}` - SIP To user
- `{timestamp}` - Call start time (YYYYMMDD_HHMMSS)

#### VoIP Command Hook

- `--voip-command` - Command to execute when VoIP call completes (supports `%callid%`, `%dirname%`, etc.)

```bash
# Notify on call completion
lc tap voip --no-filter-policy allow -i eth0 --voip-command 'notify.sh %callid% %caller% %called%' --insecure
```

#### Performance Tuning

- `--pattern-algorithm` - Pattern matching algorithm: `auto`, `linear`, `aho-corasick`
- `--pattern-buffer-mb` - Memory budget for pattern buffer in MB
- `--tcp-performance-mode` - TCP performance mode: `minimal`, `balanced`, `high_performance`, `low_latency`
- `--tcp-reassembly-shards` - Number of flow-sharded TCP assemblers (default: `1`)

### DNS-Specific Flags (tap dns only)

These flags are only available with the `lc tap dns` subcommand:

#### DNS Filtering

- `--dns-port` - DNS port(s) to capture, comma-separated (default: `53`)
- `--udp-only` - Capture UDP DNS only (ignore TCP DNS)
- `--domain` - Filter by domain pattern (glob-style, e.g., `*.example.com`)
- `--domains-file` - Load domain patterns from file (one per line, # for comments)
- `--detect-tunneling` - Enable DNS tunneling detection (default: `true`)

With `tap.packet_dedup.enabled` set to false, its default, a selected complete TCP DNS message can reach structured DNS logs and canonical notice analysis even when its original also contains an unselected message. PCAP still requires every message sharing the original to pass selection. Finite replay processes earlier admitted raw batches before committing the completed DNS event to the shared notice timeline. With packet deduplication enabled, DNS analysis follows the originals admitted by the deduplicated path.

#### DNS Tunneling Command Hook

- `--tunneling-command` - Command to execute when DNS tunneling is detected
- `--tunneling-threshold` - DNS tunneling score threshold for triggering command (0.0-1.0, default: `0.7`)
- `--tunneling-debounce` - Minimum time between alerts per domain (default: `5m`)

### Email-Specific Flags (tap email only)

These flags are only available with the `lc tap email` subcommand:

#### Protocol Selection

- `--protocol` - Email protocol to capture: `smtp`, `imap`, `pop3`, `all` (default: `all`)

#### Port Configuration

- `--smtp-port` - Plaintext SMTP port(s), comma-separated (default: `25,587`)
- `--imap-port` - Plaintext IMAP port(s), comma-separated (default: `143`)
- `--pop3-port` - Plaintext POP3 port(s), comma-separated (default: `110`)

#### Email Filtering

- `--address` - Filter by email address pattern (matches sender OR recipient, glob-style)
- `--sender` - Filter by sender address pattern (MAIL FROM, glob-style)
- `--recipient` - Filter by recipient address pattern (RCPT TO, glob-style)
- `--subject` - Filter by subject pattern (glob-style)
- `--mailbox` - Completed IMAP mailbox filter; requires `imap` or `all` (glob-style)
- `--command` - Completed IMAP message-command filter: `FETCH` or `APPEND`; requires `imap` or `all` (glob-style)

#### Email Pattern Files

- `--addresses-file` - Load address patterns from file (one per line)
- `--senders-file` - Load sender patterns from file (one per line)
- `--recipients-file` - Load recipient patterns from file (one per line)
- `--subjects-file` - Load subject patterns from file (one per line)
- `--keywords-file` - Load keywords from file for subject/body matching (Aho-Corasick)

#### Body Capture

- `--capture-body` - Enable bounded native body previews for SMTP, POP3 and IMAP (default: false)
- `--max-body-size` - Maximum body preview size in bytes (default: `65536`, 64 KiB; `0` selects that default)

Body capture is opt-in for every native mail protocol; keywords never enable it implicitly and can only inspect retained preview content. The default preview limit is `65536` bytes (64 KiB); `0` selects that default. `tap.email.capture_body` requires a boolean and `tap.email.max_body_size` accepts decimal integers from `0` through `2147483647`. SMTP and `all` additionally require a preview limit no larger than `1048576` bytes (1 MiB), within the existing shared canonical application-retention envelope. Pure POP3/IMAP modes have no additional canonical 1 MiB setting restriction; their existing native content, session and aggregate bounds still apply. A preview limit is not a reservation or a process-memory limit.

The SMTP preview setting also reaches canonical SMTP and file analysis independently of `files.max_size`. Explicit `--capture-body=false` disables the separate log preview opt-in; omitting the email body setting preserves that log option. POP3/IMAP previews support native selection without adding canonical email events or file extraction for those protocols.

Email settings resolve explicit flags, then exact `LIPPYCAT_TAP_EMAIL_*` environment variables, then `tap.email.*` YAML values, then defaults. The selected values and pattern files become an immutable snapshot before debug or runtime startup; global `email.*` settings are unchanged. Ports must be nonempty strings of distinct decimal values from 1 through 65535, with no overlap between protocols; port settings for inactive protocols are rejected. Empty local selectors clear only their own source. Selected pattern files must contain at least one valid pattern. See the [tap email configuration reference](../../docs/manual/src/appendices/config-reference.md#tap-email-configuration) for every exact key and environment variable.

Routine email startup diagnostics summarize content filters without logging sender, recipient, subject, mailbox, command or keyword selector text. Deliberately requested protocol stdout/JSON and structured `smtp.log` metadata retain their documented fields.

### HTTP-Specific Flags (tap http only)

These flags are only available with the `lc tap http` subcommand:

#### Port Configuration

- `--http-port` - HTTP port(s) to capture, comma-separated (default: `80,8080,8000,3000,8888`)

#### HTTP Filtering

- `--host` - Filter by host pattern (glob-style)
- `--path` - Filter by path/URL pattern (glob-style)
- `--method` - Filter by HTTP methods (comma-separated, e.g., `GET,POST`)
- `--status` - Filter by status codes (e.g., `404`, `4xx`, `400-499`)
- `--user-agent` - Filter by User-Agent pattern (glob-style)
- `--content-type` - Filter by Content-Type pattern (glob-style)

#### HTTP Pattern Files

- `--hosts-file` - Load host patterns from file (one per line)
- `--paths-file` - Load path patterns from file (one per line)
- `--user-agents-file` - Load user-agent patterns from file (one per line)
- `--content-types-file` - Load content-type patterns from file (one per line)
- `--keywords-file` - Load keywords for path, query, User-Agent and optional body matching

#### Body Capture

- `--capture-body` - Enable HTTP body content capture (for keyword matching)
- `--max-body-size` - Maximum body size to capture in bytes (default: 64KB)

#### Native Resources and Configuration

- `--http-buffer-bytes` - Aggregate logical retention (default: `67108864`)
- `--http-max-sessions` - Shared session/parser limit (default: `1000`)
- `--http-max-header-bytes` - Start/header/trailer limit (default: `1048576`)

Tap HTTP settings use explicit flags, then matching `LIPPYCAT_TAP_HTTP_*` environment variables, then `tap.http.*` YAML values, then defaults. Text keys are `ports`, `host_pattern`, `path_pattern`, `methods`, `status_codes`, `user_agent_pattern`, `content_type_pattern`, `hosts_file`, `paths_file`, `user_agents_file`, `content_types_file` and `keywords_file`; environment suffixes are the uppercase keys. Ports require a string of distinct decimal ports from 1 through 65535, including in YAML (default `80,8080,8000,3000,8888`); explicitly empty ports are invalid. Empty selectors disable only that source. Selected pattern files must contain at least one valid pattern and are loaded once before debug or runtime startup.

Resource keys are `buffer_bytes`, `max_sessions`, `max_header_bytes`, `capture_body` (boolean) and `max_body_size`, with the same uppercase environment suffixes. `--http-buffer-bytes` defaults to 67108864 shared logical bytes for originals, framing, provenance, parser workspace and proofs; `--buffer-size` also limits retained packet count. `--http-max-sessions` defaults to 1000 and `--http-max-header-bytes` to 1048576. Native page and context reservations are charged before admission; configurations below the required reservation minimum fail before startup. The same typed snapshot supplies canonical HTTP analysis ports and its body-preview profile; header and preview sizes must fit the existing 1 MiB representability limits. These logical limits are not Go heap or RSS bounds.

HTTPS content selection and TLS key delivery are unavailable in `tap http` and `hunt http`. Nonempty `--tls-keylog` or `--tls-keylog-pipe` settings are rejected before startup. Local sniff and watch decryption are separate features.

### TLS-Specific Flags (tap tls only)

These flags are only available with the `lc tap tls` subcommand:

#### Port Configuration

- `--tls-port` - TLS port(s) to capture, comma-separated (default: `443`)

#### SNI Filtering

- `--sni` - Filter by SNI pattern (glob-style, e.g., `*.example.com`)
- `--sni-file` - Load SNI patterns from file (one per line)

```bash
# Alert on DNS tunneling detection
sudo lc tap dns --no-filter-policy allow -i eth0 \
  --tunneling-command 'echo "ALERT: %domain% score=%score%" >> /var/log/tunneling.log' \
  --tunneling-threshold 0.7 \
  --tunneling-debounce 5m \
  --insecure

# Send to SIEM
sudo lc tap dns --no-filter-policy allow -i eth0 \
  --tunneling-command 'curl -X POST https://siem.example.com/alert \
    -d "domain=%domain%&score=%score%&entropy=%entropy%&queries=%queries%&srcips=%srcips%&time=%timestamp%"' \
  --tunneling-threshold 0.8 \
  --insecure
```

**Tunneling Command Placeholders:**

| Placeholder   | Description                      | Example                     |
| ------------- | -------------------------------- | --------------------------- |
| `%domain%`    | Suspicious domain (or parent)    | `evil.example.com`          |
| `%score%`     | Tunneling score (0.0-1.0)        | `0.85`                      |
| `%entropy%`   | Entropy score                    | `4.20`                      |
| `%queries%`   | Query count observed             | `1523`                      |
| `%srcips%`    | Source IPs (comma-separated)     | `192.168.1.10,192.168.1.20` |
| `%hunter%`    | Hunter ID ("local" for tap mode) | `local`                     |
| `%timestamp%` | Detection time (RFC3339)         | `2025-01-11T14:30:22Z`      |

**Alerting Behavior:**

- Alerts trigger when a domain's tunneling score crosses the threshold
- Debounce prevents alert fatigue (same domain won't alert again until debounce expires)
- Commands execute asynchronously (don't block packet processing)

## Use Cases

### Single-Machine VoIP Capture

When you need full VoIP analysis on a single machine:

```bash
sudo lc tap voip --no-filter-policy allow -i eth0 \
  --sip-user alicent,robb \
  --per-call-pcap \
  --per-call-pcap-dir /var/voip/calls \
  --tls-cert server.crt --tls-key server.key
```

Monitor via TUI:

```bash
lc watch remote --addr localhost:55555 --tls-ca ca.crt
```

### Single-Machine DNS Capture

When you need DNS monitoring with tunneling detection on a single machine:

```bash
sudo lc tap dns --no-filter-policy allow -i eth0 \
  --auto-rotate-pcap \
  --auto-rotate-pcap-dir /var/dns/pcaps \
  --tunneling-command '/opt/scripts/alert.sh %domain% %score% %srcips%' \
  --tunneling-threshold 0.7 \
  --tls-cert server.crt --tls-key server.key
```

Monitor via TUI:

```bash
lc watch remote --addr localhost:55555 --tls-ca ca.crt
```

### Edge Node with Upstream Forwarding

Deploy tap nodes at edge locations, forwarding to central processor:

```bash
# Edge tap node
sudo lc tap voip --no-filter-policy allow -i eth0 \
  --processor central-processor:55555 \
  --tls-cert edge.crt --tls-key edge.key --tls-ca ca.crt

# Central processor (receives from multiple edge taps)
lc process --listen 0.0.0.0:55555 \
  --tls-cert server.crt --tls-key server.key --tls-ca ca.crt \
  --tls-client-auth
```

### Development/Testing

Quick capture without TLS:

```bash
sudo lc tap --no-filter-policy allow -i lo --insecure
```

### Virtual Interface Integration

Expose filtered traffic to third-party tools:

```bash
# Capture and expose on virtual interface
sudo lc tap voip --no-filter-policy allow -i eth0 --virtual-interface --insecure

# Monitor with Wireshark
wireshark -i lc0
```

## Security

### LI delivery encoding

LI-enabled `tap` and every protocol subcommand accept `--li-delivery-timestamp-format legacy-12|etsi-8`
(default `legacy-12`) and
`--li-delivery-matched-target-format bare|target-identifier` (default `bare`).
They are independent startup settings. Their root-level YAML keys are
`li.delivery.timestamp_format` and `li.delivery.matched_target_format`;
environment overrides are `LIPPYCAT_LI_DELIVERY_TIMESTAMP_FORMAT` and
`LIPPYCAT_LI_DELIVERY_MATCHED_TARGET_FORMAT`. Explicit flags take precedence.
Unknown values fail startup.

`etsi-8` emits the standard 8-octet timestamp and rejects seconds outside
`0..4294967295`; valid fractions within the final second remain supported.
`target-identifier` emits typed, escaped X1 target XML only for one unambiguous
admitted target. Multi-target and untyped legacy username tasks omit optional
attribute 17. Other serialization failures fail encoding without fallback.
The default preserves the existing 12-octet timestamps, bare SIP/RTP targets, and
RADIUS attribute-17 absence.

Upgrade and verify receivers before enabling either format. Queued and journaled
frames keep their original bytes through replay and rollback, so receivers must
accept mixed formats for the full lifetime of deliverable older records. Future
default changes require a separate receiver-readiness decision. See
[encoding compatibility and migration](../../docs/LI_INTEGRATION.md#x2x3-encoding-compatibility-and-migration)
for a configuration example and rollout order.

### Selective IRI policies

LI builds support task-level IRI policies through the X1 v1.23.1 POI capability
profile. Optional `--li-iri-policy-profile` selects a JSON file of national event
mappings and known POI facts; its shared YAML key is `li.iri_policy_profile` and
environment variable is `LIPPYCAT_LI_IRI_POLICY_PROFILE`. The ADMF must use the
project-owned generic-object adapter. See [Selective IRI policies](../../docs/LI_IRI_POLICIES.md)
for the schema contract, examples, and restart/replay requirements.

### Lawful Interception X1 mTLS

LI builds host the X1 administration endpoint when `--li-enabled` is set. X1
always requires mutual TLS: configure `--li-x1-listen`, `--li-x1-tls-cert`,
`--li-x1-tls-key`, and `--li-x1-tls-ca`. The CA file is required and is used to
verify ADMF client certificates. Tap fails startup if any of these X1 settings
is missing or invalid.

See [Lawful Interception](../../docs/manual/src/part5-advanced/lawful-interception.md)
for the complete deployment configuration.

Optional SIP call-leg grouping is configured under `tap.li.correlation` in YAML.
All matching methods default off. Trusted session headers, including proprietary
headers, parent Call-ID references, SDP origins and independently enabled chaining
rules can select one shared X2/X3 ID without changing authorization or delivery
selection. Coordinate the MDF profile before enabling it. Durable adopted decisions
use a separate initialized encrypted store; startup blindness and uncertain writes
limit restart guarantees. See [call-leg correlation](../../docs/LI_INTEGRATION.md#optional-sip-call-leg-correlation)
for the hierarchy, defaults, limits, key setup and offline initialization.

`wait_timeout` (default `5s`) bounds a pending correlation decision; reaching
that deadline or deferred-queue capacity releases the reserved ID as uncertain
without discarding packets because of correlation. `shutdown_timeout` (default
`10s`) bounds correlation cleanup separately from delivery shutdown. Both keys
accept positive durations through YAML or the corresponding
`LIPPYCAT_TAP_LI_CORRELATION_*`
environment variables. A still-running storage operation retains its file lock
and resources until it finishes; a timeout does not cancel filesystem I/O or
guarantee restart continuity for a decision that never became durable.

Response-only legs stay standalone without observed initial-request evidence. A busy
correlation writer leaves new adoptions standalone while retained unrelated IDs remain
usable. Origin-history overload quarantines only that origin; stale observation
generations cannot revive old candidates. Configured-store failures remain startup
errors; explicitly omitting the store loses restart continuity. Activity is persisted
at the next maintenance commit, so crash recovery uses the last durable retention
boundary.

TLS is enabled by default. Use `--insecure` for local testing without TLS.

Tap transport switches use `--insecure`, `LIPPYCAT_TAP_INSECURE`, or YAML `tap.insecure`, and `--tls-client-auth`, `LIPPYCAT_TAP_TLS_CLIENT_AUTH`, or `tap.tls.client_auth`. Explicit flags, including `=false`, override the documented environment variable, then YAML, then the default `false`. Values must be full `true` or `false`, case-insensitively without whitespace; YAML booleans are also accepted. The root YAML `insecure` key is a fallback only when `tap.insecure` is absent; opposite valid file values are rejected even with a higher-priority override. See [transport security settings](../../docs/SECURITY.md#transport-security-settings) for validation and compatibility details.

### Production Mode Enforcement

Set `LIPPYCAT_PRODUCTION=true` to enforce mutual TLS for tap serving and block `--insecure`. The environment variable accepts `true` or `false` case-insensitively after trimming whitespace. Unset, empty, or whitespace-only values disable production mode; any other nonempty value stops startup without printing that value:

```bash
export LIPPYCAT_PRODUCTION=true
lc tap --no-filter-policy allow -i eth0 --insecure  # ERROR: cannot use --insecure in production mode
lc tap --no-filter-policy allow -i eth0 \
  --tls-cert server.crt --tls-key server.key \
  --tls-ca ca.crt --tls-client-auth  # OK
```

### TLS Configuration

**Server TLS (One-Way Authentication):**

```bash
lc tap --no-filter-policy allow -i eth0 \
  --tls-cert /etc/lippycat/certs/server.crt \
  --tls-key /etc/lippycat/certs/server.key
```

**Mutual TLS (Two-Way Authentication):**

```bash
lc tap --no-filter-policy allow -i eth0 \
  --tls-cert /etc/lippycat/certs/server.crt \
  --tls-key /etc/lippycat/certs/server.key \
  --tls-ca /etc/lippycat/certs/ca.crt \
  --tls-client-auth
```

See [docs/SECURITY.md](../../docs/SECURITY.md) for complete TLS setup.

### Upstream failover

Use `--processors upstream-a:55555,upstream-b:55555` instead of the scalar
`--processor` to configure ordered alternatives. The first successful connection
stays active until it fails; recovery of an earlier candidate does not trigger
failback. Attempt timeout, reconnect count, and endpoint backoff use the same
[selection settings as hunters](../hunt/README.md#processor-failover).

```yaml
tap:
  processors:
    - address: 192.0.2.20:55555
      tls_server_name: upstream-a.example.com
    - upstream-b.example.com:55555
  failover:
    attempt_timeout: 10s
    reconnect_attempts: 1
    retry_initial: 1s
    retry_max: 60s
```

Endpoint objects support only `address` and optional `tls_server_name`; they
inherit existing TLS credentials and verification policy. A server-name override
requires TLS. A CLI selector replaces configured selectors. Scalar/list selectors
at the same priority conflict; the legacy `--upstream` and
`tap.upstream_addr` aliases remain supported individually.

Upstream selection supports both forwarding modes. Authenticated raw relay v1
preserves original hunter identities and requires explicit mutual-TLS origin
delegation. Optional reliable central-scope delivery retains records at the source
until the common destination signs durable acceptance. Independent upstreams keep
separate analysis and deduplication state.

See [processor failover and reliable packets](../../docs/PROCESSOR_FAILOVER.md) for
upgrade order, `relay_origins`, signed shared policy, reliable receiver configuration,
offline store provisioning, encryption and the exact delivery limits.

Tap capture and local outputs remain in process while an external upstream is
unavailable. Omitting an upstream keeps standalone operation.

## Configuration File

All flags can be specified in `~/.config/lippycat/config.yaml`:

```yaml
tap:
  interfaces:
    - eth0
  bpf_filter: ""
  promiscuous: false
  buffer_size: 10000
  sip_buffer_size: 0 # Automatic: match buffer_size
  batch_size: 100
  batch_timeout_ms: 100

  # Management interface
  listen_addr: ":55555"
  id: "edge-tap-01"
  max_hunters: 0
  max_subscribers: 100
  processor_addr: ""

  # PCAP writing
  write_file: ""
  auto_rotate_pcap:
    enabled: false
    output_dir: "/var/capture/bursts"
    idle_timeout: "30s"
    max_size: "100M"

  # Command hooks
  pcap_command: "gzip %pcap%"
  command_timeout: "30s"
  command_concurrency: 10

  # VoIP-specific PCAP (only applies to tap voip)
  per_call_pcap:
    enabled: true
    output_dir: "/var/capture/calls"
    file_pattern: "{timestamp}_{callid}.pcap"
  voip_command: ""

  # Protocol detection
  enable_detection: true

  # TLS (enabled by default unless --insecure is set)
  tls:
    cert_file: "/etc/lippycat/certs/server.crt"
    key_file: "/etc/lippycat/certs/server.key"
    ca_file: "/etc/lippycat/certs/ca.crt"
    client_auth: false

  # VoIP-specific (for tap voip)
  voip:
    sip_user: ""
    udp_only: false
    sip_ports: ""
    rtp_port_ranges: ""
    pattern_algorithm: "auto"
    pattern_buffer_mb: 64
    tcp_performance_mode: "balanced"
    tcp_reassembly_shards: 1

  # DNS-specific (for tap dns)
  dns:
    ports: "53"
    udp_only: false
    domain_pattern: ""
    domains_file: ""
    detect_tunneling: true

# DNS tunneling detection alerts (applies to processor and tap dns)
processor:
  tunneling_command: "/opt/scripts/alert.sh %domain% %score% %srcips%"
  tunneling_threshold: 0.7
  tunneling_debounce: "5m"
```

## Comparison with Other Modes

| Feature                 | `lc sniff`     | `lc tap`        | `lc tap voip`  | `lc tap dns`   | `lc tap email` | `lc tap http`  | `lc tap tls`   | `lc hunt` + `lc process` |
| ----------------------- | -------------- | --------------- | -------------- | -------------- | -------------- | -------------- | -------------- | ------------------------ |
| Local capture           | Yes            | Yes             | Yes            | Yes            | Yes            | Yes            | Yes            | Hunt only                |
| TUI server              | No             | Yes             | Yes            | Yes            | Yes            | Yes            | Yes            | Process only             |
| Per-call PCAP           | No             | No              | Yes (default)  | No             | No             | No             | No             | Process only             |
| Auto-rotate PCAP        | No             | Yes             | Yes            | Yes (default)  | Yes (default)  | Yes (default)  | Yes (default)  | Process only             |
| DNS tunneling detection | No             | No              | No             | Yes            | No             | No             | No             | Process only             |
| HTTPS decryption        | No             | No              | No             | No             | No             | No             | No             | Process only             |
| Fingerprinting          | No             | No              | No             | No             | No             | No             | JA3/JA3S/JA4   | Process only             |
| Upstream forwarding     | No             | Yes             | Yes            | Yes            | Yes            | Yes            | Yes            | Process only             |
| Distributed capture     | No             | No              | No             | No             | No             | No             | No             | Yes                      |
| Deployment              | Single machine | Single machine  | Single machine | Single machine | Single machine | Single machine | Single machine | Multi-machine            |
| Use case                | Quick analysis | General capture | VoIP calls     | DNS monitoring | Email capture  | HTTP           | TLS analysis   | Distributed production   |

## Performance Tuning

### Capture Buffer Lanes

Tap uses separate regular, SIP-priority, and merged-output lanes. Automatic mode
(`--sip-buffer-size 0`) matches the SIP capacity to `--buffer-size`; a positive
value is an explicit override. Larger capacities retain more packets during a
bounded burst but consume more memory.

The SIP counters describe successive outcomes rather than three independent
loss totals:

| Counter                        | Meaning                                                                                                                                 |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------- |
| `sip_priority_classified`      | Packets recognized and routed through the SIP-priority path, including packets later demoted or finally dropped.                        |
| `capture_buffer_sip_demotions` | Classified SIP packets rejected by the full priority lane but accepted by the regular lane. This is priority pressure, not packet loss. |
| `capture_buffer_sip_drops`     | Classified SIP packets rejected by both input lanes. This is final packet loss.                                                         |

Use the regular, SIP, and output length/capacity gauges to locate saturation.
Persistent overload still requires more downstream throughput or a narrower
capture filter.

SIP scheduling promotions use a bounded bidirectional flow table. A complete
packet-local SIP start line can promote a flow; incomplete-prefix and cleartext
port hints are optional and disabled by default. Port `5061` is not a default
cleartext hint. These hints only choose a capture buffer lane: they do not grant
filter permission or replace SIP parsing and TCP reassembly.

SIP priority and TCP queue ordering use the capture interface and the ordered VLAN and tunnel path. Two mirrored interfaces can share scheduling state when they have the same explicit observation domain and path. A SIP start on another VLAN cannot promote a continuation or hold it behind an unrelated handshake.

The five `--sip-priority-*` settings apply to tap and every protocol subcommand.
Each setting resolves an explicit flag, its exact environment variable, the
selected configuration file, then its default. For example:

```yaml
tap:
  sip_priority:
    promotion_max_flows: 4096
    promotion_idle_timeout: 2m0s
    port_hints: false
    partial_prefix_hints: false
    cleartext_ports: ['5060', '5070']
```

The environment variables are `LIPPYCAT_TAP_SIP_PRIORITY_PROMOTION_MAX_FLOWS`,
`LIPPYCAT_TAP_SIP_PRIORITY_PROMOTION_IDLE_TIMEOUT`,
`LIPPYCAT_TAP_SIP_PRIORITY_PORT_HINTS`,
`LIPPYCAT_TAP_SIP_PRIORITY_PARTIAL_PREFIX_HINTS`, and
`LIPPYCAT_TAP_SIP_PRIORITY_CLEARTEXT_PORTS`. The last uses one non-empty CSV record
of decimal ports from `1` through `65535`; YAML requires a list of strings.
Use `cleartext_ports: []` or `--sip-priority-cleartext-ports=` for no port matches.
Explicit `false` overrides lower-priority hints. Booleans accept only native
booleans or full `true`/`false` words, case-insensitively. Flow counts require
unsigned decimal integers within the platform integer range; zero is invalid.
The idle timeout requires a positive, representable Go duration string with units.
Empty environment values and malformed values fail before the debug listener or
capture starts.

### Batch Configuration

```bash
# Low latency
lc tap --no-filter-policy allow -i eth0 --batch-size 32 --batch-timeout 50 --insecure

# High throughput
lc tap --no-filter-policy allow -i eth0 --batch-size 256 --batch-timeout 500 --insecure
```

### VoIP TCP Performance

```bash
# Balanced (default)
lc tap voip --no-filter-policy allow -i eth0 --tcp-performance-mode balanced --insecure

# High-traffic environments
lc tap voip --no-filter-policy allow -i eth0 --tcp-performance-mode high_performance --insecure

# Benchmark-proven multi-core reassembly; independent flows may run in parallel
lc tap voip --no-filter-policy allow -i eth0 --tcp-reassembly-shards 4 --insecure

# Low latency real-time analysis
lc tap voip --no-filter-policy allow -i eth0 --tcp-performance-mode low_latency --insecure
```

TCP reassembly sharding is opt-in. Both directions of one connection always use
the same shard, while independent connections can use different cores. The
configured total buffered-page limit is partitioned across shards rather than
multiplied; the per-connection limit is unchanged. Reassembly gap and bounded
retention counters are summed across shards. Increasing the shard count also
adds an assembler and stream-pool overhead per shard, so benchmark the expected
flow mix and tune `processor.detection_workers` with it. Set the value back to
`1` to restore the single-assembler path if CPU, heap, gap, or drop telemetry
regresses.

## Troubleshooting

### Permission Issues

```bash
# Check interface permissions
ip link show eth0

# Run with sudo or set capabilities
sudo setcap cap_net_raw,cap_net_admin+ep /usr/local/bin/lc
```

### TUI Connection Issues

```bash
# Verify tap is listening
ss -tlnp | grep 55555

# Test TLS connection
openssl s_client -connect localhost:55555 -CAfile ca.crt
```

### High Memory Usage

```bash
# Reduce buffer sizes
lc tap --no-filter-policy allow -i eth0 --buffer-size 5000 --sip-buffer-size 2500 --max-subscribers 20 --insecure
```

## See Also

- [cmd/sniff/README.md](../sniff/README.md) - CLI-only packet capture
- [cmd/hunt/README.md](../hunt/README.md) - Distributed edge capture
- [cmd/process/README.md](../process/README.md) - Central aggregation
- [cmd/watch/README.md](../watch/README.md) - TUI monitoring
- [docs/SECURITY.md](../../docs/SECURITY.md) - TLS/mTLS setup
- [docs/PERFORMANCE.md](../../docs/PERFORMANCE.md) - Performance tuning
- [docs/VIRTUAL_INTERFACE.md](../../docs/VIRTUAL_INTERFACE.md) - Virtual interface guide

### LI delivery buffer limits

LI builds accept independent `--li-delivery-x2-queue-bytes` and
`--li-delivery-x3-queue-bytes` budgets per destination/interface, optional
`--li-delivery-x3-max-age` (for example `5m`) and
`--li-delivery-memory-budget-bytes`. The existing queue-size flag limits PDUs per
destination **and interface**. New byte/age limits default to disabled.

Optional encrypted X2 persistence uses `--li-delivery-x2-spool-dir`,
`--li-delivery-x2-spool-max-bytes` and `--li-delivery-x2-spool-key-file`. Recovery
defaults to held records; `--li-delivery-x2-spool-export-manifest` exports identities
for review and `--li-delivery-x2-spool-replay-manifest` requests exact authorized
replay after ADMF startup synchronization;
`--li-delivery-x2-spool-replay-policy=purge` explicitly discards recovered records.
Enqueue success does not acknowledge disk sync. X3 remains memory-only unless
its independent journal is explicitly configured. See the
[delivery sizing, configuration and recovery policy](../../docs/LI_INTEGRATION.md#delivery-byte-limits-age-and-x2-persistence)
before enabling persistence.

Persistent X3 uses `--li-delivery-x3-spool-dir`,
`--li-delivery-x3-spool-max-bytes`, an independent
`--li-delivery-x3-spool-key-id`/`--li-delivery-x3-spool-key-file`, and a positive
`--li-delivery-x3-max-age`. It requires encrypted LI administrative state and
ADMF startup reconciliation. Normal call completion drains already accepted
content without extending its original retention deadline. Task/destination
withdrawal and explicit call cancellation revoke that content. Recovered X3 is
held until an exact version-2 approval and current authorization both permit it.
See [persistent X3 recovery](../../docs/LI_INTEGRATION.md#persistent-x3-and-historical-delivery).

Independent PDU caps are available through `--li-delivery-x2-queue-size` and
`--li-delivery-x3-queue-size`; each defaults to zero, inheriting the legacy
`--li-delivery-queue-size` cap. `physical_queue_bytes` counts shared encoded payload
once, while `queue_bytes` counts every destination copy.

## RADIUS capture

`lc tap radius` observes visible UDP authentication and accounting on 1812/1813
and additional `--radius-port` ports. Shared `--radius-username`, `--radius-mac`,
`--radius-attribute`, and scoped `--radius-line-profile` / `--radius-line-id`
predicates use exact, conjunctive matching. Ordinary capture needs no LI build
or task. The shared `radius.*` YAML keys and `LIPPYCAT_RADIUS_*` environment
variables configure the same profiles and bounded transaction state.

For hunt and tap, explicit local BPF restrictions and remote BPF policy also constrain RADIUS capture; the RADIUS service-port predicate does not bypass either restriction. Include both request and response directions and every service port needed for transaction correlation in those restrictions. A BPF match controls capture admission and never establishes subscriber identity or grants application selection.

See the [RADIUS operator guide](../../docs/RADIUS.md) for flag defaults, supported
messages, MAC and line mapping rules, mirrored BRAS/BNG deployment, counters and
local tap and direct mutual-TLS hunt/process POI setup. Synthetic distributed
release verification has passed with upgraded peers; external operator and MDF
acceptance remain pending. Relays preserve ordinary outputs but cannot authorize X2.

### Complete ADMF task definitions

LI defaults to compatibility admission for partial ADMF snapshots. Enable
`--li-admf-complete-task-contract` only after establishing complete task
definitions and repairing held unknown-window tasks, or verifying that a
complete startup snapshot will replace them. The startup policy holds new
incomplete pull definitions as non-enforcing candidates until completed.
Use `tap.li.admf_complete_task_contract: true` in YAML. See the
[LI definition convergence and rollout guidance](../../docs/LI_INTEGRATION.md#complete-task-contract-and-definition-convergence)
for lifecycle completeness, replay, and the lack of authoritative pull freshness.

## Opt-in VoIP eBPF media admission

`voip --rtp-ebpf` enables Linux socket-level admission for media belonging to
selected calls. It is off by default and retains libpcap capture. Use
`--rtp-ebpf-mode=shadow` for bounded diagnostics and
`--rtp-ebpf-failure-policy=closed` to change the default scoped runtime fail-open
behavior. Mode/policy flags alone do not enable it. Pre-match RTP is not retained.

Within one capture domain, an INVITE with SDP can retain RTP admission across
adjacent proxy hops when the observed Via chains differ by one prepended hop
and the SDP is unchanged. The admission bridge matches responses to their
own observed request branches through ordinary ringing and provisional SDP
that matches the final answer. A `487` on a linked hop can leave admission
enforcing while a new downstream branch continues from a still-pending
observed ancestor. Missing Via evidence, unresolved sibling forks, divergent
responses, and changes to SDP still use the configured fallback. Reliable
provisional negotiation continues to require exact branch linkage.

VoIP RTP admission settings under `hunter.voip.rtp_ebpf` and `tap.voip.rtp_ebpf` are checked before debug listeners, stores or kernel setup, even when admission is disabled. Booleans accept only true/false; counts require positive integers or unsigned decimal text, and `shadow_sample_every` must fit uint32. Durations accept positive duration strings or integer nanoseconds. Nulls, fractional counts, overflow and invalid mode/policy names fail. Changed flags override the corresponding lower-priority leaf, including explicit false. Startup uses the checked, detached candidate. Existing defaults, enabled-session representation limits and interface-domain rules remain unchanged; mode or policy alone never enables admission.

With `--rtp-ebpf`, including shadow mode, IP/CIDR selectors can select eligible
media independently of a selected call. Explicit packet predicates and userspace
output checks still apply. With eBPF disabled, tap puts IP/CIDR filters in classic
BPF: a mixed IP and SIP-identity configuration can capture IP-matched RTP but
reject it in userspace if it has no selected-call association. Disabling admission
therefore does not preserve unassociated-media output for mixed filters. True
IP-only configurations have no SIP-identity filter requiring that association.

`--rtp-ebpf-shadow-sample-every=N` (default `1`, positive) samples approximately
one in N frame identities using the same eligibility rule in the kernel and
userspace; identical copies share eligibility and every eligible copy is counted.
The option does not enable admission. Sampled outcomes remain incomplete
when frame, ownership, revision, or publication evidence is missing or ambiguous;
counts do not prove parity for all traffic. Loss categories remain separate.

Tap normalizes nonpositive `--pcap-grace-period` to the existing five-second
default before constructing routing; endpoint retirement and call completion use
the same effective grace. Retired proof has a separate bounded pool shared across
observation domains, configured under `tap.voip.rtp_ebpf` with `replay_window`
(default `2m`), `replay_guard_capacity` (`10000`) and `replay_guard_bytes`
(`2097152`). Unrecordable retirements cause temporary domain-wide uncertainty until
the last failure plus the window; sustained overload may extend it. Expiry does
not protect against arbitrary old captures with identical unbound wire identities. Healthy proof is unaffected by proof-free INFO/OPTIONS and exact retransmissions. New pressure-time proof is quarantined within existing derivation bounds and revalidated after pressure; incomplete or exhausted evidence remains unknown until a fresh complete exchange. Quarantine expires at first observation plus `replay_window` plus `pending_ttl`; repeated pressure cannot extend it.

See [VoIP eBPF admission](../../docs/VOIP_EBPF_ADMISSION.md) for explicit filter
semantics, platform/privilege requirements, observation domains, configuration,
failure states and verification status.

## Processor-selected local media

VoIP selection uses the shared learned-rule engine for bounded bindings, expiry,
source scope and installation. SIP interpretation and RTP/RTCP qualification stay
in the VoIP adapter, the only production adapter. Existing configuration stays
valid; there is no public generic-rule syntax or RADIUS subscriber-rule adapter.
New peers prefer generic control, with exact legacy VoIP compatibility for
explicitly unsupported peers. Typed packet evidence is negotiated separately:
upgrade receivers and every relay before producers, and check effective
installation rather than treating a kernel endpoint hit as capture authority.
See [control and evidence compatibility](../../docs/DISTRIBUTED_MEDIA.md#control-compatibility-and-packet-evidence).

`tap voip` accepts `--signalling-policy matched|all|none` and
`--media-policy local|processor`, retaining defaults `matched` and `local`.
Processor-selected media runs the same central publisher and bounded local
subscription inside the tap, without loopback gRPC. Configure
`tap.voip.media_rules.sources` using the actual local source ID `<tap-id>-local`,
concrete interface names and corresponding `tap.voip.interface_domains`.

The 13 shared media-rule settings are type-checked before startup, including
disabled configurations. Existing zero defaults remain; malformed values and
subscription-channel allocation overflow are rejected before resource acquisition.
See the [configuration reference](../../docs/manual/src/appendices/config-reference.md#learned-rule-configuration-compatibility)
for accepted types and the separate publisher settings.

Publisher source mappings and call lifetimes are also validated before debug,
optional RTP admission or persistent storage opens. Domain IDs retain their full
uint32 range without coercion or wrapping. The complete checked configuration is
retained for startup; processor media policy requires valid source mappings even
when publication was not separately enabled.

Managed `local_only` selectors, exact current media association and rule expiry
apply locally. Existing BPF/port restrictions and eBPF failure policy remain in
force. Optional `tap.packet_dedup.enabled` uses independent consumer decisions;
its default is disabled. See [distributed media selection](../../docs/DISTRIBUTED_MEDIA.md)
for a complete tap configuration, policy combinations, bounds and LI integration.

### Central LI task selection and source metadata

LI builds accept `--li-task-filter-distribution-scope local_only` (default
`distributed`) or root-level `li.task_filter_distribution_scope`. This keeps task
selectors central and exports scoped media grants instead of target patterns.
Grant-based capture needs compatible peers, current signed grants plus exact
media rules, verified mTLS and the LI-owned reliable encrypted capture profile.
Initial SIP needs an independently authorized source, such as trusted tap-local
capture; a media-only grant does not authorize SIP and LI rejects `all` signalling.

`--li-delivery-capture-source-metadata` or root-level
`li.delivery.capture_source_metadata: true` enables the private capture node,
interface and domain extension for compatible MDFs. It defaults to `false`.
Processor delivery identity and sequencing remain stable across source changes;
legacy journal bytes replay unchanged. See [central LI selection and the receiver
contract](../../docs/DISTRIBUTED_MEDIA.md#li-central-task-selection).

## SMS-over-IMS

VoIP taps decode GSM7/UCS2 SMS and join multipart messages for call details.
Optional `--sms-keywords "urgent,maintenance"` or `--sms-keywords-file keywords.txt`
adds case-insensitive literal matching to existing capture selection. Empty
keywords disable filtering and do not delay packet output. With filtering
enabled, complete multipart text is matched across segment boundaries before
eligible contributing packets are released. Configuration and resource limits
live under `tap.voip.sms`; see [SMS-over-IMS](../../docs/SMS_OVER_IMS.md).

With keyword filtering enabled, tap decodes each complete observed 3GPP SMS body for keyword and multipart selection. Supplied decoded text and segment annotations cannot replace the body of that frame.

With SMS keyword filtering enabled, a multipart match depends on every required part. Before using a queued multipart result, `tap voip` rechecks the contributing selections and the assembly lifetime. Withdrawal of a required part discards any queued packet products that depend on that multipart match. Related SIP responses and RP reports that use a cached keyword decision must pass the same contributor checks within the original assembly lifetime.

All eight SMS settings are validated before debug listeners, stores or capture setup, even when keyword filtering is disabled. Counts require positive integers, lifetime requires duration text, and keyword values are not coerced. Keyword files are read once during preflight; startup consumes the checked values. See the linked configuration reference for accepted types and explicit empty overrides.

### Structured DNS notices

Use `--dns-notices --log-dir ./logs --log-streams notice` to record DNS tunneling
findings without a command hook. DNS mode retains `--detect-tunneling`; the shared
threshold/debounce options and existing aliases control one canonical detector.
Raw upstream forwarding delegates findings to the processor; event forwarding
produces them locally and preserves their identity upstream. Received notices and
transport/WAL replay do not execute commands. Explicit local PCAP reanalysis may
produce a fresh finding and run an operator-configured command.

The default seven log streams remain unchanged. The
[DNS notice guide](../../docs/manual/src/part5-advanced/dns.md#structured-dns-security-notices)
describes bounded evidence, scoped capture clocks, TUI/query support, privacy,
and command compatibility limits.
