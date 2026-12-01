# Watch Command - Interactive TUI Monitoring

The `watch` command provides interactive Terminal User Interface (TUI) monitoring for packet capture. It supports live capture, PCAP file analysis, and remote node monitoring.

## Commands

### Live Capture (Default)

```bash
# Live capture on default interface
lc watch

# Explicit live mode
lc watch live

# Live capture on specific interface
lc watch live -i eth0

# With BPF filter
lc watch live -i eth0 -f "port 5060"

# Promiscuous mode
lc watch live -i eth0 -p
```

**Flags:**

- `-i, --interface` - Network interface(s) to monitor, comma separated (default: `any`)
- `-f, --filter` - BPF filter expression
- `-p, --promiscuous` - Enable promiscuous mode
- `--enable-gpu` - Enable GPU-accelerated VoIP parsing
- `--gpu-backend` - GPU backend: `auto`, `cuda`, `opencl`, `cpu-simd`
- `--gpu-batch-size` - Batch size for GPU processing (default: 100)
- `--buffer-size` - Maximum packets in memory (default: 10000)
- `--debug-log` - Write debug logs to file (helps diagnose capture issues)

### File Analysis

```bash
# Analyze single PCAP file
lc watch file capture.pcap

# Analyze multiple PCAP files (merged display)
lc watch file sip.pcap rtp.pcap signaling.pcap

# With BPF filter
lc watch file capture.pcap -f "port 5060"

# With TLS decryption (for HTTPS, SMTPS, etc.)
lc watch file https-capture.pcap --tls-keylog sslkeys.log

# Multiple files with filter
lc watch file call1.pcap call2.pcap -f "udp"
```

**Arguments:**

- `files...` - One or more PCAP files to analyze (required)

**Flags:**

- `-f, --filter` - BPF filter expression
- `--tls-keylog` - Path to SSLKEYLOGFILE for TLS decryption
- `--buffer-size` - Live/remote packet ring and retained event capacity (default: 10000); does not limit offline packet or event completeness

**Complete offline packets:** Every logical packet accepted by the source-level
`-f` BPF filter is normalized, ordered and indexed as a complete immutable base
before browsing starts. Ordered application analysis then continues in the background.
Reassembly and decapsulation can change the logical packet count and effective
link type relative to the original capture. Navigation, packet details,
interactive filters (including removal and clearing), and saves cover the complete
dataset, regardless of `watch.buffer_size` or display-cache eviction. The header
shows total packets. Statistics separates global and matching counts from cached
rows/cache bytes and index bytes; the bottom area stays reserved for notifications.
Global statistics cover the dataset; matching statistics cover the last completed
query. Endpoint/cardinality estimates remain bounded and are labelled separately.

Normalized packets are ordered by timestamp, then argument order and original
source sequence, using bounded temporary disk storage before analysis. Backward
timestamps are supported without altering timestamps or deduplicating packets.
The opening modal reports reading, sorting and indexing; Escape cancels any phase.
Sorting files share the disk budget with current and replacement datasets and
queries, so opening needs additional temporary disk space. Up to 64 regular-file
sources are supported. Read errors and invalid BPF filters also fail indexing;
a failed source never publishes a successful partial dataset.
PCAP and single-section, single-interface PCAPNG files can be mixed; split
multi-interface or multi-section PCAPNG captures first. Reader records/PCAPNG
blocks are capped at 16 MiB. Per-source pending IP fragments are capped at 4,096
flows and 16 MiB, with a 30-second capture-time expiry.

Packet filtering runs as a cancellable complete summary scan. The previous query
remains installed until the new rows, description, and matching statistics are
ready together. Escape cancels without changing that query. Offline Events also
stores and filters every metadata event admitted by the completed analysis.
Its total, matching, and cached row counts are separate; cache eviction does not
remove events. Each arrival has a separate row, including repeated event IDs and
amended snapshots. Calls retains bounded history. Stateful analysis consumes the
full stream and finalizes before completed metadata and Events publish together.
Base network fields, raw details and export are usable first; Protocol/Info, app
metadata, protocol statistics, Events, Calls and decryption remain explicitly
pending until analysis completes.

Press `w` to save all packets matching the completed packet query, or all dataset
packets when no packet filter is active. Export streams a fixed snapshot to
nanosecond PCAP. A selected reassembled IPv4 or IPv6 datagram exports its admitted
physical fragment records in source order with their original bytes, link type,
timestamps and captured/wire lengths. Packet detail shows the assembled bytes.
Mixed output link types are rejected; export
those inputs separately. Missing timestamps or timestamps outside unsigned
32-bit Unix seconds are rejected instead of altered. Empty results report no
packets to save. Escape cancels export. Only a successful export replaces the
destination atomically; failure or cancellation removes the temporary output and
preserves any existing destination. Export needs additional disk space beside
the destination, outside the offline session budget.

Bounded file readers reject out-of-range PCAP fractional timestamps, overflowing PCAPNG tick/offset conversion and PCAPNG captured lengths above a nonzero interface snaplen. Valid timestamps retain separate seconds/nanoseconds, including dates outside the signed 64-bit Unix-nanosecond range. Invalid records do not advance expiry or acquire payload locators. Base construction fails explicitly rather than publishing a partial index.

#### TLS Decryption

When analyzing PCAP files containing TLS-encrypted traffic (HTTPS, SMTPS, IMAPS, etc.), you can provide an SSLKEYLOGFILE to decrypt and view the plaintext content.

**Generating an SSLKEYLOGFILE:**

Most browsers and applications can export TLS session keys when the `SSLKEYLOGFILE` environment variable is set:

```bash
# Firefox / Chrome
SSLKEYLOGFILE=/tmp/sslkeys.log firefox

# curl
SSLKEYLOGFILE=/tmp/sslkeys.log curl https://example.com

# Python requests (requires PyOpenSSL)
import sslkeylog
sslkeylog.set_keylog("sslkeys.log")
```

**Using with lc watch:**

```bash
# Capture traffic (separate terminal)
tcpdump -i eth0 -w https.pcap port 443

# Analyze with decryption
lc watch file https.pcap --tls-keylog /tmp/sslkeys.log
```

The TUI will show a "TLS" indicator in the header when decryption is enabled. In the packet details panel, decrypted content appears in a dedicated "Decrypted Content" section with HTTP syntax highlighting.

**For comprehensive documentation:** See [docs/TLS_DECRYPTION.md](../../docs/TLS_DECRYPTION.md) for key log generation, distributed key forwarding, Wireshark integration, and troubleshooting.

### Remote Monitoring

```bash
# Remote monitoring with default nodes file
lc watch remote

# Connect directly to one processor
lc watch remote --processor processor.example.com:55555 --tls-ca ca.crt

# With custom nodes file
lc watch remote --nodes-file /path/to/nodes.yaml

# With TLS (CA verification)
lc watch remote -P processor.example.com:55555 --tls-ca ca.crt

# With mutual TLS (mTLS)
lc watch remote -P processor.example.com:55555 --tls-ca ca.crt --tls-cert client.crt --tls-key client.key

# Insecure mode for testing
lc watch remote -P localhost:55555 --insecure
```

Packet-mode nodes send packets, and the TUI derives its Events view locally.
Event-mode nodes send normalized events without packet rows. A standalone tap
with `--forward-mode events` starts analysis when an event monitor connects and
releases it after the last disconnect unless another output needs it. Monitoring
batches identify existing server analysis to avoid duplicate events. Use an
updated TUI and node together for packet-mode event derivation.

**Flags:**

- `-P, --processor` - Processor address (host:port) to connect directly
- `-n, --nodes-file` - Path to nodes YAML file (default: `~/.config/lippycat/nodes.yaml` or `./nodes.yaml`)
- `--insecure` - Allow insecure connections without TLS (testing only)
- `--tls-ca` - CA certificate for server verification
- `--tls-cert` - Client certificate for mutual TLS
- `--tls-key` - Client private key for mutual TLS
- `--tls-skip-verify` - Skip TLS certificate verification (INSECURE - testing only)
- `--tls-server-name` - Override server name for TLS verification
- `--buffer-size` - Maximum packets in memory (default: 10000)

## TUI Navigation

### Global Keys

- `Tab` - Switch between views
- `q` / `Ctrl+C` - Quit
- `?` - Help

### Mouse and Keyboard in Dialogs

Click a button to perform its action. Tab and Shift+Tab move between fields,
lists, and enabled buttons; Enter or Space activates a focused button. Existing
list and text-editing shortcuts remain available when those controls have focus.
Disabled buttons cannot be activated. The action bar wraps in narrow terminals;
use the wheel over a list to scroll its contents.

Click a protocol row to select it, then choose **Apply**; double-clicking a row
also applies it. In file dialogs, single-click selects, **Open** opens a file or
enters a directory, and double-click performs the same navigation in open mode.
Click breadcrumbs or **Up** to change directories, and click the search or
filename field to edit it. **New folder** and **Show details** provide the
corresponding file-browser controls.

In save mode, selecting an existing file fills its filename; double-clicking
focuses that name without saving. Choose **Save** to submit it. An existing
destination requires **Replace** confirmation; **Keep editing** returns to the
filename. **Cancel edit** leaves the current inline edit, while **Cancel** closes
the file dialog. These controls also apply to Settings file pickers.

The filter manager provides **New**, **Edit**, **Delete**, and **Close** buttons.
Click a filter row to select it, or its checkbox to toggle it. Search, Type,
Status, editor fields, and hunter targets are clickable. Hunter selectors have
**All**, **None**, **Confirm**, and **Cancel** controls. Target choices remain
local until confirmed; filter targets only offer compatible hunters. An empty
filter target list means all compatible hunters, while an empty subscription
means receiving packets from none.

Clicking outside a dialog cancels only its visible layer. Offline opening and
filtering dialogs also have **Cancel** buttons and stay open while cleanup
finishes. If cleanup fails, use **Retry cleanup** or **Quit** where offered.

### Packet View

- `j` / `k` / `Up` / `Down` - Navigate packets
- `g` / `Home` - Jump to first packet
- `G` / `End` - Jump to last packet
- `Enter` - View packet details
- `Ctrl+S` - Save packets to PCAP file

Live packet rows are a bounded diagnostic feed. Under load, the TUI samples
detail packets, can drop full detail batches, and evicts the oldest pending rows
so recent traffic remains visible. The Statistics view exposes **Sampled Out**,
**Batch Queue Drops**, **Pending Evictions**, and the end-to-end retained
percentage. These losses affect TUI detail visibility, not exact ingress
telemetry, upstream capture flow control, or PCAP output. Treat the displayed
packet list as incomplete whenever retention is below 100%; use PCAP output for
loss-sensitive analysis. Recognized SIP bypasses adaptive sampling but remains
subject to the later batch and ring limits. Offline PCAP replay uses a separate
preserve-all path.

Remote Statistics includes **Hunter health** for each source: **Reported health** and **Processor selection**, with selection state, reason and active/attempt endpoint. Sources marked as not yet having reported statistics show `Awaiting source statistics`; a heartbeat without statistics can still report valid health. Absent selection details are unavailable. Selection describes transport setup, not proof of source activation or current capture authority. `WARNING` may indicate pending setup, retries or blocked authority as well as pressure; terminal/source faults remain `ERROR`, including during shutdown; otherwise shutdown reports `STOPPING`.

The displayed last-heartbeat time is initialized at registration, then refreshed by processor receipt of an accepted heartbeat or packet activity. Sender timestamps are diagnostic, not freshness authority. Stale detection and cleanup use the processor’s local monotonic receive clock; existing intervals and timeouts are unchanged. Packet activity can refresh this time without a new source health or statistics report, so a recent value does not prove fresh source statistics or capture authority.

Remote Statistics shows **Reliable packet custody** per hunter: spool state, local and acknowledged sequence frontiers, retained records/bytes, pending loss ranges and oldest retained age. No-owner, unavailable and restored-unknown states remain explicit; an empty queue differs from a known zero age. Faulted or closed snapshots are last-known values. There is no fleet custody sum, and the compatibility `replayed` counter is omitted from this view.

The custody view scopes values by producer, destination and receipt scope, and shows **Delivery counter epoch** with batch/packet-product attempts, repeats, unclassified attempts, committed acknowledgements, exact duplicate receipts and separate loss-only counters. Missing delivery counters or a missing epoch remain unavailable; a valid epoch can report zeros. Epochs are local to one hunter construction, not restored history. There are no fleet counter sums or derived loss rates.

In remote Statistics, **Hunter stage losses** shows **Capture**, **Analysis**, **Queue**, **Unsupported kind**, and **Transport** for each hunter and its processor owner. A reported snapshot includes zeros as `0`. Missing stats show `Stage counters: unavailable`; an explicit no-report state shows `Stage counters: unavailable (source not reported)`. Older peers without source availability information show `Source availability: unknown (received snapshot)` alongside any received values. Availability does not prove freshness or capture generation. Stage counts can overlap and use different units; Analysis counts reported analysis opportunities or refusals. Do not sum these counters as packet loss or derive loss percentages or node health from them. They are separate from TUI detail-feed sampling and queue losses.

Reported drops per captured record is a pressure heuristic: the received legacy drop count divided by the captured-record count, expressed per hundred captured records. It is not a unique packet-loss percentage; the populations can differ and the value can exceed 100%. Only available source snapshots with a positive captured-record denominator contribute to the displayed ratio. Zero captured records, explicitly unreported sources and unavailable snapshots do not mean measured zero loss. Older peers can supply a received ratio while source availability remains unknown. A fleet ratio identifies how many sources contributed; an overflowing aggregate is unavailable. These are cumulative snapshots for their reporting lifetimes, not per-second or sliding-window rates.

Fleet packet counts, drop pressure and load distribution use one snapshot per hunter. For repeated reports with one known `counter_epoch`, Statistics uses a report that contains all the highest cumulative packet counts. Repeated reports with different or unknown epochs, or with no single report containing those counts, remain in per-processor details. Fleet packet coverage is partial when a source is omitted.

The retirement summary uses the highest cumulative value when several processors report the same hunter and counter epoch. Reports for the same hunter with different or unknown epochs appear in the detail view only.

Kernel/backend drop observations, capture-buffer refusals, analysis/transport outcomes and TUI detail-feed losses remain separate diagnostics. Their populations can overlap; the Statistics view does not present their sum as a total packet-loss percentage. TUI detail retention uses its own accepted detail-feed population and describes visible rows, not network capture completeness.

### Nodes View (Remote Mode)

- `s` - Subscribe to hunters
- `d` - Unsubscribe from hunters
- `Enter` - Connect to processor

CPU and RAM use persistent text colors based on utilization: the normal theme
foreground below 70%, Solarized orange (`#cb4b16`) from 70%, and Solarized red
(`#dc322f`) from 90%. Escalation requires three distinct actual metrics samples;
repeated snapshots and redraws do not count. Elevated color clears below 65% and
high color below 85%. These presentation thresholds do not change node health.
CPU/RAM values no longer flash or show change arrows.

The displayed CPU percentage remains raw process usage: 100% means one core, so
values can exceed 100%. Color classification divides that percentage by the
reported effective CPU capacity in cores, including fractional quotas. Capacity
reflects visible CPU affinity and cgroup quota constraints, including restrictive
ancestors; it is not a guaranteed CPU reservation. RAM color compares process RSS
with the reported cgroup memory limit. This is an approximate process-to-limit
ratio: it excludes other memory charged to the cgroup.

Linux memory samples refresh RSS, cgroup membership and applicable visible ancestor limits on every collection. A failed read clears that measurement rather than retaining an earlier value. `memory_rss_available` distinguishes measured zero RSS from unavailable RSS; `memory_limit_state` distinguishes unavailable, unlimited and finite limits, including a finite zero. The Nodes view shows measured zero RSS as `0` and unavailable zero as `-`; legacy positive values remain displayable. Memory utilization needs a positive finite limit. Ancestors hidden by the namespace cannot be measured; unresolvable paths are unavailable. On cgroup v1, ancestor limits apply only with hierarchy accounting enabled. V1 limits are unavailable in 32-bit processes because kernel word size is ambiguous; RSS and v2 sampling remain supported. Platforms without an RSS backend report unavailable memory instead of substituting Go runtime allocation.

Linux CPU samples use the process clock tick rate reported by the kernel. The first sample, failed reads and counter regressions report unavailable CPU rather than zero; sampling resumes after a fresh baseline and a valid elapsed interval. A measured zero remains valid, and usage can exceed 100%. CPU sampling failures do not discard independently available memory or CPU capacity measurements.

Both metrics share the validated percentage thresholds
`watch.nodes_resources.elevated` (default 70) and `watch.nodes_resources.high`
(default 90). Values must be finite and satisfy 0 < elevated < high <= 100;
invalid pairs are logged and replaced by both defaults. The default clearing gap
is five percentage points. For low or closely spaced custom thresholds, the gap
shrinks to half the elevated threshold or half the distance between thresholds,
whichever is smaller. Missing capacity or memory limits, invalid metrics, and disconnected
nodes use neutral text. Additive capacity and sample-timestamp telemetry fields
preserve compatibility: older clients ignore them, while older nodes or
intermediaries may omit them. Without an actual metrics sample timestamp,
resource colors stay neutral even when values can still be displayed.

For an admission-enabled selected hunter or processor/tap, the Nodes view also
shows per-domain unique unknown-call totals, overlapping uncertainty reasons,
duplicate-bearing header-group counters and elapsed degradation. These aggregate
diagnostics appear in table and graph layouts; duplicate counters are cumulative
and do not count current unknown calls. Older nodes omit the additive telemetry.
See [media admission diagnostics](../../docs/VOIP_EBPF_ADMISSION.md#failure-and-diagnostic-modes).

Packet totals share one subtle activity marker per node. Advancing captured or
forwarded totals briefly use a green (`#859900`) background only when the rounded
displayed total changes; counter resets establish a new baseline without a
highlight. Filter changes use a neutral blue (`#268bd2`) background with a signed
delta. These temporary cells use Solarized base3 (`#fdf6e3`) text. `NEW` and
`RECOVERED` mark observed lifecycle transitions. Initial snapshots and
subscription changes establish a baseline without join alerts. Idle counters do
not imply stale or disconnected nodes.

The table and graph share the same cues. A stationary recent-event line shows the
latest lifecycle or health transition, its age, and any additional events in the
preceding 30 seconds. It disappears after 30 seconds and is omitted on very short
terminals. Counter and filter cues last about one second and lifecycle markers
about five seconds, expiring on the next UI tick even while capture is paused.

In remote **Settings**, select **Nodes highlighting** and press `Enter` to switch
between `normal` (default) and `quiet`. Quiet mode retains persistent CPU/RAM
foreground colors, labels, status, and recent events while suppressing temporary
counter, filter, and lifecycle backgrounds and border accents. The change takes
effect immediately without restarting capture and is saved as
`watch.nodes_highlighting` in the configuration file.

### Calls View (VoIP)

- `j` / `k` - Navigate calls
- `Enter` - View call details

## Configuration

In live and remote **Settings**, **Packet Buffer Size** and **Event Buffer Size**
control retention independently. Press `Enter` to edit and again to apply without
restarting capture; `Esc` cancels. Shrinking a buffer keeps its newest entries.
The settings are saved as `watch.buffer_size` and `watch.event_buffer_size`.
Until an event buffer preference is saved, it defaults to the packet buffer size
(10,000 by default). Offline event browsing continues to cover the complete
disk-backed event history.

All flags can be specified in the configuration file:

```yaml
watch:
  buffer_size: 10000
  event_buffer_size: 10000 # independent live/remote event retention
  nodes_highlighting: normal # normal or quiet
  gpu:
    enabled: false
    backend: "auto"
    batch_size: 100

tui:
  tls:
    enabled: false
    ca_file: ""
    cert_file: ""
    key_file: ""
```

## Nodes File Format

For remote monitoring, the nodes file specifies processor endpoints:

```yaml
processors:
  - name: processor-1
    address: processor1.example.com:55555
    tls:
      enabled: true
      ca_file: /path/to/ca.crt
      cert_file: /path/to/client.crt
      key_file: /path/to/client.key

  - name: processor-2
    address: processor2.example.com:55555
    tls:
      enabled: true
      ca_file: /path/to/ca.crt
```

## Examples

### VoIP Monitoring Setup

```bash
# Terminal 1: Start processor
lc process --listen :55555 --insecure

# Terminal 2: Start hunter
sudo lc hunt voip -i eth0 --processor localhost:55555 --insecure

# Terminal 3: Watch traffic
lc watch remote -P localhost:55555 --insecure
```

### PCAP Analysis Workflow

```bash
# Analyze captured VoIP traffic
lc watch file voip-capture.pcap

# Filter for specific SIP traffic
lc watch file voip-capture.pcap -f "port 5060"

# Analyze multiple related captures
lc watch file signaling.pcap media.pcap
```

## See Also

- [docs/TLS_DECRYPTION.md](../../docs/TLS_DECRYPTION.md) - TLS decryption guide
- [docs/TUI_REMOTE_CAPTURE.md](../../docs/TUI_REMOTE_CAPTURE.md) - Remote capture setup guide
- [docs/SECURITY.md](../../docs/SECURITY.md) - TLS/mTLS configuration
- [internal/pkg/tui/CLAUDE.md](../../internal/pkg/tui/CLAUDE.md) - TUI architecture

### Offline indexing lifecycle

`watch file` completes normalization, ordering and base indexing before installing
an immutable base revision 0. Startup, file dialogs, settings and restarts share
this workflow. The opening modal reports phase, source count, logical packets,
scanned bytes, elapsed time, disk usage and backing policy. Escape cancels the
open and waits for cleanup. Failure/cancellation before a base succeeds preserves
the previous ready dataset.

The modal closes at base readiness. A nonmodal header reports ordered analysis;
Ctrl+X cancels analysis while preserving base browsing, base-field filtering,
raw details and export. Escape continues to cancel active filters/exports. Protocol,
Info and application metadata/statistics, Events, Calls and decrypted results
remain explicitly pending. Analysis failure/cancellation retains the base; reopen
to retry. No provisional scan-time IDs are exposed.

Completed analysis publishes immutable revision 1 packet metadata, statistics,
complete Events and bounded Calls together. Dependent packet filters requested
while pending are queued without replacing the installed query or descriptions.
Publication refreshes that chain (or the installed filter) and preserves selection
by PacketID. Refresh failure/cancellation keeps the old base query explicitly
labeled revision 0. Pins and exports retain their own revision across publication;
only whole-session replacement/quit cancels them.

Browsing loads bounded pages and selected details asynchronously. Cache eviction
does not discard logical packets or events or change packet/event loss counters.
Offline Events filters scan the complete event dataset asynchronously; Escape or
a failed scan preserves the last successful filter and query. Flow navigation
uses complete bounded queries, while packet export still uses the packet query.
Live/remote Events and all Calls views retain bounded histories.

Offline resource flags (also available when switching from live/remote mode):

| Flag                         | Viper key                        | Default                |
| ---------------------------- | -------------------------------- | ---------------------- |
| `--offline-session-dir`      | `watch.offline.session_dir`      | OS temporary directory |
| `--offline-backing-policy`   | `watch.offline.backing_policy`   | `source`               |
| `--offline-max-disk-bytes`   | `watch.offline.max_disk_bytes`   | 4 GiB                  |
| `--offline-cache-bytes`      | `watch.offline.cache_bytes`      | 64 MiB                 |
| `--offline-max-record-bytes` | `watch.offline.max_record_bytes` | 8 MiB                  |
| `--offline-max-sources`      | `watch.offline.max_sources`      | 64                     |

Flags override their corresponding YAML/Viper keys. Byte settings are positive
integer byte counts; maximum record bytes must fit both cache and disk budgets.
The backing policy accepts `source` or `snapshot` and is frozen per open.
The default `source` policy keeps the original capture handles open and reads
packet bytes on demand. Keep those files unchanged until the session and its
exports finish. In-place edits or truncation cause explicit read/export errors;
opening a replacement path never substitutes new bytes into the old session.
Renamed or unlinked inputs remain readable through the original handle where
the operating system permits it. Already returned owned details remain valid.

Use `--offline-backing-policy snapshot` for independence from later input edits.
It creates and validates a private copy before indexing, charging its full size
to the session disk budget. Gzip classic PCAP uses an owned decompressed backing;
snapshot mode also temporarily charges the compressed copy. Normalized/reassembled bytes
are retained separately. There is no automatic copy after a source-change error.
`max_sources` must be between 1 and 64. The session parent directory must exist
and be writable. For example:

```yaml
watch:
  offline:
    session_dir: /var/tmp
    backing_policy: source
    max_disk_bytes: 4294967296
    cache_bytes: 67108864
    max_record_bytes: 8388608
    max_sources: 64
```

The ready dataset and replacement share disk/cache budgets. Disk accounting
includes summaries, details, offsets, manifests, and completed/in-progress query
files, event records and event query vectors, source snapshots, decompressed inputs, and derived packet bytes. Allow
room for both datasets during replacement, both metadata revisions, and filtered
query vectors. Revisions share the same originally validated source handles.
All-match queries use implicit packet IDs without a per-packet query file. Normalized storage can be larger than the source capture. A configured
budget limit, physical disk exhaustion, or permission error is surfaced explicitly;
failed opens/queries preserve the previous completed dataset/query. Free space,
choose a writable session directory, or raise the disk budget before retrying.
Normal cancellation/shutdown removes owned temporary sessions; cleanup errors
remain visible and failed-open cleanup can be retried. Never delete an active
session directory manually. Resource exhaustion
fails the replacement without publishing a partial dataset. Leave offline mode
before changing budgets. These limits do not constitute a process RSS limit:
readers, analysis, compatibility event/call histories, and the Go runtime have separate overhead.
Event pages and selected details share the display cache budget; maximum record
bytes applies to event records as well as packets. Generic event history excludes
file bodies. Event storage or finalization failure fails analysis explicitly;
an incomplete event prefix is never presented as complete. Failure after base
publication preserves the base with an explicit analysis error.
Offline SIP framing additionally caps active TCP streams at 4,096, total frame
buffers at 16 MiB, and SIP messages at 64 KiB; tighter configured SIP stream,
message, and content limits also apply. A framing resource limit fails analysis
explicitly; an already published base remains usable. TLS key logs are read into a bounded session snapshot and are not
watched for changes during replay. Retained TLS plaintext is capped at 16 MiB
across all connections and both directions in each offline session. Exceeding
this analyzer budget fails analysis explicitly; an already published base
remains usable. The plaintext budget is separate from the display cache; allocation
overhead is additional.

## DHCP/NTP and inventory observations

The Events view receives typed DHCPv4/NTP message observations without enabling
file logs, through local live/offline analysis, remote event subscription, or
monitoring packet fallback. DHCP/NTP preserve every accepted message and expose
partial input and bounded association context. Events can be filtered by their
canonical fields; UDP includes network message events, while inventory remains
available in the All view.

Inventory analysis is enabled by default for all observed eligible unicast hosts
and services. Optionally restrict subjects with `--inventory-local-cidrs`, or
disable inventory with `--inventory=false`. Configure event-mode producers
separately for remote inventory. Scope separates sensors, epochs, interfaces,
and offline inputs. Known-host events appear as soon as a completed TCP handshake
or both UDP directions confirm a host. Known-service events appear once the responder
and analyzed protocol are confirmed. They do not wait for connection expiry;
ordinary connection summaries retain their existing expiry behavior. In remote
packet mode, the TUI derives these events locally from received packets. Use the
All view and filter for `known` to find both kinds. Changing offline policy changes
the analysis identity.
Sensitive DHCP identifiers/names and inventory details require subscriber and
server permission; policy omissions are reported separately from local ring
eviction. See the [network observation guide](../../docs/manual/src/part5-advanced/structured-protocol-logs.md#network-observations)
for evidence, defaults, bounded state, and compatibility behavior.
