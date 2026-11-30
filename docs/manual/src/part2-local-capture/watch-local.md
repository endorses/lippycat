# Interactive Capture with `lc watch` {#interactive-capture-with-lc-watch}

`lc watch` provides an interactive Terminal User Interface (TUI) for real-time packet monitoring. If `lc sniff` is like tcpdump, then `lc watch` is like Wireshark — but in your terminal.

<!-- i18n:skip -->

<figure id="fig-live-packet-details">

![lippycat live capture with protocol-colored packets and the selected packet's details, layers, and hex dump](../assets/live-packet-details.png)

<figcaption>Live packet capture with the packet details pane enabled.</figcaption>

<!-- i18n:skip -->

</figure>

## Live Capture Mode {#live-capture-mode}

### Starting Live Capture {#starting-live-capture}

Start live capture in the default mode:

<!-- i18n:skip -->

```bash
sudo lc watch
```

Explicitly specify live mode:

<!-- i18n:skip -->

```bash
sudo lc watch live
```

Capture on a specific interface with a BPF filter:

<!-- i18n:skip -->

```bash
sudo lc watch live -i eth0 -f "port 5060"
```

Enable promiscuous mode:

<!-- i18n:skip -->

```bash
sudo lc watch live -i eth0 -p
```

**Key flags:**

| Flag               | Short | Default | Description                                       |
| ------------------ | ----- | ------- | ------------------------------------------------- |
| `--interface`      | `-i`  | `any`   | Network interface(s), comma-separated             |
| `--filter`         | `-f`  | —       | BPF filter expression                             |
| `--promiscuous`    | `-p`  | `false` | Promiscuous mode                                  |
| `--buffer-size`    | —     | `10000` | Maximum packets in memory                         |
| `--max-calls`      | —     | `5000`  | Maximum VoIP calls in memory                      |
| `--enable-gpu`     | —     | `false` | Enable GPU-accelerated VoIP parsing               |
| `--gpu-backend`    | `-g`  | `auto`  | GPU backend: `auto`, `cuda`, `opencl`, `cpu-simd` |
| `--gpu-batch-size` | —     | `100`   | Batch size for GPU processing                     |
| `--debug-log`      | —     | —       | Write debug logs to file                          |

### TUI Layout {#tui-layout}

The interface is organized into five tabs:

| Tab        | Shortcut       | Purpose                                          |
| ---------- | -------------- | ------------------------------------------------ |
| Capture    | `Alt+1`        | Packets, calls, DNS queries, email, HTTP traffic |
| Nodes      | `Alt+2`        | Hunter/processor node management                 |
| Statistics | `Alt+3`        | Protocol breakdown, traffic analytics            |
| Settings   | `Alt+4`        | Capture configuration                            |
| Help       | `Alt+5` or `?` | Searchable keybindings and workflows             |

### Global Keybindings {#global-keybindings}

These work on any tab:

| Key                     | Action                 |
| ----------------------- | ---------------------- |
| `Space`                 | Pause/resume capture   |
| `p`                     | Open protocol selector |
| `Tab` / `Shift+Tab`     | Next / previous tab    |
| `Alt+1` through `Alt+5` | Jump to tab            |
| `?`                     | Jump to Help tab       |
| `q` / `Ctrl+C`          | Quit                   |

### Capture Tab Navigation {#capture-tab-navigation}

The Capture tab is the main view. Navigate with vim-style keys:

| Key             | Action                                         |
| --------------- | ---------------------------------------------- |
| `j` / `↓`       | Scroll down                                    |
| `k` / `↑`       | Scroll up                                      |
| `g` / `Home`    | Jump to first packet                           |
| `G` / `End`     | Jump to last packet                            |
| `PgUp` / `PgDn` | Page up / down                                 |
| `h` / `←`       | Focus left pane (packet list)                  |
| `l` / `→`       | Focus right pane (details/hex)                 |
| `d`             | Toggle details panel                           |
| `t`             | Toggle time display (clock / relative)         |
| `v`             | Toggle view mode (packets / protocol-specific) |
| `x`             | Flush/clear all packets                        |
| `w`             | Save packets to PCAP                           |

Press `d` on the Capture tab to toggle the packet details pane shown in {{#figure fig-live-packet-details}}. It shows the selected packet's metadata, protocol layers, and hex dump.

### Filtering in the TUI {#filtering-in-the-tui}

Press `/` on the Capture tab to enter filter mode. Type a filter expression and press `Enter` to apply.

**Filter types:**

| Filter       | Example             | Description              |
| ------------ | ------------------- | ------------------------ |
| Protocol     | `protocol:voip`     | Show only VoIP traffic   |
| Text (all)   | `text:all alicent`  | Search all fields        |
| Text (src)   | `text:src 10.0.0.1` | Search source            |
| Text (dst)   | `text:dst 10.0.0.1` | Search destination       |
| Text (info)  | `text:info INVITE`  | Search info field        |
| BPF port     | `port 5060`         | Specific port            |
| BPF host     | `host 10.0.0.1`     | Source or destination IP |
| VoIP Call-ID | `callid abc123`     | Specific call            |
| SIP method   | `method:INVITE`     | SIP method type          |

**Filter management:**

| Key         | Action             |
| ----------- | ------------------ |
| `/`         | Enter filter mode  |
| `Enter`     | Apply filter       |
| `Escape`    | Cancel             |
| `c`         | Remove last filter |
| `C` (Shift) | Clear all filters  |

### View Modes {#view-modes}

Press `v` to toggle between protocol-specific views:

| Protocol | Views                  |
| -------- | ---------------------- |
| VoIP     | Packets ↔ Calls        |
| DNS      | Packets ↔ Queries      |
| HTTP     | Packets ↔ HTTP Traffic |
| Email    | Packets ↔ Emails       |

RADIUS does not have a separate aggregate view. Its decoded, credential-redacted
metadata appears in the normal packet list and detail panel in live and file
sessions.

The DNS queries view groups counts by domain. Response-time averages use only responses marked as correlated by source analysis; matching transaction IDs or display timestamps do not establish a pair. Uncorrelated responses still count as responses but do not contribute to the response-time average.

## PCAP File Analysis {#pcap-file-analysis}

### Opening PCAP Files {#opening-pcap-files}

Analyze previously captured traffic — no elevated privileges needed:

Open a single PCAP file:

<!-- i18n:skip -->

```bash
lc watch file capture.pcap
```

Open multiple PCAP files in a merged display:

<!-- i18n:skip -->

```bash
lc watch file sip.pcap rtp.pcap signaling.pcap
```

When opening multiple files, packets are merged and displayed in timestamp order.

Opening first normalizes and orders all accepted logical packets in private
temporary storage. The progress modal shows reading, sorting and base-indexing
phases, source count, logical packets/bytes, elapsed time, and temporary disk
usage. Escape cancels opening and waits for cleanup; failure or cancellation
before a complete base is ready preserves the previous dataset. Input BPF (`-f`)
applies before indexing; reassembly and decapsulation can change logical packets
relative to source records.

Once the complete ordered base is ready, the modal closes and browsing starts
while ordered analysis continues. Network addresses/ports, timestamps, lengths,
raw details and export are available. Protocol, Info, application metadata,
protocol statistics, Events, Calls and decrypted results show pending rather
than absence. The header identifies analysis status and the packet view revision.
Ctrl+X cancels analysis while retaining the base; Escape still cancels a filter
or export. If analysis fails or is cancelled, the valid base remains usable;
reopen the file to retry analysis.

Every indexed packet remains navigable, filterable, and exportable after cache
eviction. `watch.buffer_size` / `--buffer-size` limits live/remote packet rings and
retained event history, not offline packet or event completeness. The header shows total
packets; Statistics separates total and matching packets from cached rows/bytes
and index bytes. The bottom area remains reserved for notifications. Global and
matching statistics cover their complete dataset/query; bounded endpoint estimates
are labelled separately. Offline Events stores every metadata event admitted by
the completed analysis, with separate total, matching, and cached counts. Each
arrival is a separate row, including repeated event IDs and amended snapshots.
Live/remote Events and all Calls views retain bounded histories.

Interactive packet filters scan the whole dataset asynchronously. Escape cancels
the scan. Failed/cancelled scans preserve the last completed query, filter labels,
and statistics. Removing/clearing filters also queries the complete dataset.
Offline Events filters likewise scan its complete history asynchronously and
preserve the last successful query on cancellation or error. Flow navigation
uses bounded complete queries; packet export continues to use the packet query.
Generic event history excludes file bodies. Finalized packet metadata and event
storage publish together as one completed analysis revision. An event storage
failure retains the valid base and reports analysis failure; a partial event
history is never published.

While analysis is pending, filters proved to use base fields can run normally.
Analysis-dependent filters are queued without changing the installed query or its
labels. Completed analysis publishes finalized metadata, global protocol
statistics, complete Events and bounded Calls together, then refreshes the
requested or installed packet filter while preserving selection by PacketID.
If that refresh fails or is cancelled, the previous query remains explicitly at
base revision 0. Each query, detail and export keeps its own immutable revision;
an export already in progress can finish across analysis publication.

Backward timestamps are supported: normalized logical packets are ordered on disk
before stateful analysis, preserving timestamps and using argument order, then
original source sequence to break ties. Sorting uses bounded memory and shares
the configured disk budget with datasets and queries. Malformed input, disk
exhaustion and invalid BPF fail base construction without publishing partial
packets. Later analysis failures preserve that complete base.
Up to 64 regular-file sources are supported; PCAP and PCAPNG files may be mixed. PCAPNG may contain multiple sections with different byte orders and multiple interfaces with different link types, timestamp resolutions and offsets. Section-local interface IDs, original timestamps and per-record framing are preserved, including through gzip and indexed sorting. Within one input operation or pass, concurrently open readers share a limit of 4,096 active interface descriptors; each section also stays within that limit. IPv4/IPv6 fragment state is isolated by section and interface; those domains share the existing reassembly limits.

Offline protocol detection, flow retention and SIP pair/continuation classification use one capture-time clock per analysis pass. The clock advances to the greatest observed timestamp, including unclassified packets; backward timestamps cannot restore expired state, and expiry applies at the deadline before refresh. Pausing the UI or waiting for wall time does not age replay state. Live capture retains a separate live clock.

During a timestamp merge, open files share one fragment capacity limit per IP family. Reading ahead in a later file cannot expire an earlier file’s pending datagram. Its timeout advances with timestamps read from that file, and reaching the end of a file releases its incomplete datagrams.

File inputs preserve the full 16-bit link-layer code in PCAP and PCAPNG records. Linux cooked v2 (SLL2, code `276`) supports IPv4/IPv6 decoding, packet details, source BPF filtering, and IP fragment/ESP-NULL processing where enabled. Its capture-host interface index stays distinct from the PCAPNG file interface ID. Unsupported cooked hardware or protocol selectors and unregistered link codes remain opaque; packet bytes and capture metadata are retained.

Bounded file readers reject malformed classic PCAP fractional timestamps: microsecond fields must be below 1,000,000 and nanosecond fields below 1,000,000,000. PCAPNG tick conversion and signed interface offsets are checked before accepting the packet; arithmetic overflow or a timestamp outside the representable Go time domain fails explicitly. Timestamps retain separate seconds and nanoseconds, so a valid date outside the signed 64-bit Unix-nanosecond range is not rejected for that reason. Enhanced and obsolete PCAPNG packet blocks must also respect a nonzero interface snaplen; zero snaplen leaves the existing bounded record limits in force. Invalid records cannot advance replay expiry or acquire a payload locator. Indexed preparation fails without publishing a partial base; streaming readers can deliver earlier accepted records before returning the later input error.

Declared finite PCAPNG section lengths must match block boundaries and end exactly as declared. Interface statistics blocks must reference a defined interface and pass checked timestamp conversion, including start/end options. Statistics do not replace packet timestamps.

**File mode flags:**

| Flag                         | Short | Default                | Description                                                         |
| ---------------------------- | ----- | ---------------------- | ------------------------------------------------------------------- |
| `--filter`                   | `-f`  | none                   | Source-level BPF filter                                             |
| `--tls-keylog`               | —     | none                   | SSLKEYLOGFILE for TLS decryption                                    |
| `--offline-backing-policy`   | —     | `source`               | Original source handles, or validated private `snapshot` copies     |
| `--offline-session-dir`      | —     | OS temporary directory | Existing writable parent of private session directories             |
| `--offline-max-disk-bytes`   | —     | `4294967296` (4 GiB)   | Combined sorting/dataset/query disk budget                          |
| `--offline-cache-bytes`      | —     | `67108864` (64 MiB)    | Display cache, pinned details, prefetch and in-flight read budget   |
| `--offline-max-record-bytes` | —     | `8388608` (8 MiB)      | Maximum encoded packet or event record; must fit cache/disk budgets |
| `--offline-max-sources`      | —     | `64`                   | Simultaneous sources, from 1 to 64                                  |

These flags override `watch.offline.*` [configuration keys](../appendices/config-reference.md#watch--watch-tui-settings).
They also apply when switching into offline mode using Settings or a file dialog.
Leave offline mode before changing resource budgets. Settings' buffer field is for
live/remote packet rings and retained event history; configure offline storage
through the flags or YAML keys above.

Disk accounting includes summaries, details, offsets, manifests, event records, and query files;
the ready and replacement datasets share the budget. Base and completed-analysis
metadata also coexist under that budget, sharing validated source backings. Allow
space for both revisions, replacements and filtered query vectors; all-match queries use implicit IDs. Normalized storage can exceed source
size. Physical disk exhaustion, configured budget limits, and permission errors
fail explicitly, preserving the last completed dataset/query. Free space or
change the directory/budget and retry. Owned temporary files are removed on
cancellation/shutdown; cleanup failures remain visible for retry. The cache budget
is not a process RSS limit: reader/reassembly, analyzer, compatibility event/call histories, and
Go runtime memory are additional. Offline TLS plaintext has a separate 16 MiB cap;
exceeding it fails analysis while preserving an already published base.

Offline file storage keeps compact searchable metadata and reads unchanged packet
bytes from the originally opened files. Keep inputs unchanged until the session
and any exports finish: edits or truncation fail reads explicitly. A replaced
pathname never supplies bytes to an existing session. Rename/unlink can retain
access through the owned handle where supported by the operating system.

Choose `--offline-backing-policy snapshot` to create validated private input copies
before indexing. Their full size counts against the disk budget. Gzip-compressed
classic PCAP and PCAPNG also need a decompressed backing; transformed packets
retain their effective bytes separately. There is no automatic snapshot fallback after a source error.
The policy is frozen per open. Base browsing does not weaken source-integrity
checks; keep inputs unchanged through background analysis and any pinned exports.

Gzip members form one decompressed capture stream, so a capture may span multiple
members. Clean completion requires valid checksums and trailers for every member;
truncated members and trailing garbage fail explicitly. Direct streaming readers
can deliver valid earlier records before reporting a later compression error.
Indexed preparation validates the complete compressed input before publishing a
base. Nested compression is unsupported, and compressed PCAPNG retains the same
section, interface and record limits as uncompressed PCAPNG.

Press `w` to export the last completed matching query, or all packets when no packet filter is active. Export writes nanosecond PCAP with the physical link type, timestamp, captured length and wire length. For indexed IPv4 and IPv6 reassembly, each selected logical row exports the physical records admitted to that datagram, in their source order. An exact duplicate ignored by reassembly adds no export record. Packet detail still shows the reassembled datagram. Export follows the selected row order, so interleaved datagrams can produce a PCAP whose timestamps move backward between rows. Mixed output link types, missing timestamps and timestamps outside unsigned 32-bit Unix seconds fail explicitly. Empty queries report no packets to save. Escape cancels export. Only a successful export replaces the destination. Export needs additional free space beside the destination, outside the session disk budget.

A complete frame can carry an IPv4 fragment through several nested tunnels. When the validated decoding steps end in VXLAN extraction, packet detail and PCAP export preserve that outer frame. This applies both while background analysis runs and after it finishes.

### TLS Decryption {#tls-decryption}

If you have a TLS key log file (e.g., from `SSLKEYLOGFILE` environment variable), you can decrypt HTTPS traffic in file analysis:

<!-- i18n:skip -->

```bash
lc watch file capture.pcap --tls-keylog keys.log
```

## TUI Features {#tui-features}

### Clickable Dialogs {#clickable-dialogs}

Dialogs support mouse and keyboard input. Click an enabled button to act, or use `Tab` / `Shift+Tab` to focus controls and `Enter` / `Space` to activate a focused button. Click text fields to edit them. The action bar wraps in narrow terminals; use the wheel over a list to scroll it. Clicking outside a dialog cancels only its visible layer.

In the protocol selector, click a row and choose **Apply**, or double-click the row to apply it. The description stays below the list so selection does not move other rows.

File dialogs provide clickable path breadcrumbs, **Up**, **New folder**, and **Show details** controls. Single-click selects a row; **Open** opens a file or enters a directory. Double-clicking also enters a directory or opens a file in open mode. Click the search or filename field to edit it; **Cancel edit** leaves the inline edit, while **Cancel** closes the dialog. The same controls apply to Settings file pickers.

In save mode, selecting an existing file fills its name and double-clicking focuses the filename without saving. Choose **Save** to submit the filename. If the destination exists, **Replace** confirms overwriting it and **Keep editing** returns to the file dialog with the name preserved.

Offline opening and filtering dialogs expose **Cancel** and remain visible while cleanup finishes. Cancellation cannot be submitted again while in progress. If cleanup fails, **Retry cleanup** and **Quit** are available where offered.

### Statistics Tab {#statistics-tab}

Press `Alt+3` to view real-time traffic statistics:

- Protocol breakdown and packet counts
- Traffic rates
- Distributed node statistics (when connected to processors)

The packet-detail view is deliberately bounded during live capture. Exact
ingress counters continue to account for every valid packet, while the detail
feed may sample packets, drop a queued detail batch, or evict the oldest packet
from its pending ring to keep the newest diagnostics visible. The Statistics
tab reports these stages separately as **Sampled Out**, **Batch Queue Drops**,
and **Pending Evictions**. **Packets Delivered** and its retained percentage
measure end-to-end detail retention from valid TUI ingress; they do not measure
capture integrity or packets written to PCAP.

Recognized SIP packets bypass adaptive detail sampling, but they can still be
lost at the later batch-queue or pending-ring stages. Offline PCAP replay uses a
separate preserve-all pending path and does not inherit live-ring eviction.

All of these TUI counters are cumulative for the current session. Do not add
successive snapshots. A low retained percentage means packet rows are an
incomplete diagnostic sample. Use the exact ingress/protocol counters for
traffic rates and a PCAP sink when complete packet evidence is required.

Toggle between Overview and Distributed sub-views with `v` or the `1`/`2` keys. Export statistics to JSON with `e`.

### Settings Tab {#settings-tab}

Press `Alt+4` to view and modify capture settings:

- Interface selection
- BPF filter configuration

### Help Tab {#help-tab}

Press `?` to open the searchable help system:

- Keybindings reference
- Filter syntax
- Commands
- Workflows

Search with `/`, navigate results with `n`/`N`. Jump to sections with `1`-`4`.

### Toast Notifications {#toast-notifications}

Status messages appear as toast notifications at the bottom of the screen, auto-dismissing after 2-5 seconds. Types include success (green), error (red), info (blue), and warning (yellow). Related toasts supersede each other — for example, "Paused" is replaced by "Resumed".

### Saving Packets {#saving-packets}

Press `w` on the Capture tab to save displayed packets to a PCAP file. A file dialog opens to choose the output path. Press `w` again to stop streaming to the file.

---

Now that you're comfortable with local capture (CLI and TUI), you're ready to learn about distributed capture in [Part III](../part3-distributed/architecture.md) — where hunters capture at the edge and processors aggregate centrally.
