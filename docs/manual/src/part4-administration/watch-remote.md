# Remote TUI Monitoring {#remote-tui-monitoring}

The TUI's remote mode (`lc watch remote`) connects to processors and displays live packet data from distributed hunters, as shown in {{#figure fig-remote-monitoring}}. It gives you a single pane of glass across multiple network segments without running capture locally.

<!-- i18n:skip -->

<figure id="fig-remote-monitoring">

<!-- i18n:skip -->

```mermaid
flowchart LR
    subgraph Edge["Network Edge"]
        H1[Hunter 1]
        H2[Hunter 2]
        H3[Hunter 3]
    end

    subgraph Central["Processor"]
        P[Aggregation]
    end

    H1 -->|gRPC| P
    H2 -->|gRPC| P
    H3 -->|gRPC| P
    TUI["lc watch remote"] <-->|gRPC/TLS| P
```

<figcaption>Remote TUI monitoring of distributed capture.</figcaption>

<!-- i18n:skip -->

</figure>

## Quick Start {#quick-start}

Connect directly to one processor:

<!-- i18n:skip -->

```bash
lc watch remote -P processor.example.com:55555 --tls-ca ca.crt
```

Connect using a nodes file:

<!-- i18n:skip -->

```bash
lc watch remote --nodes-file nodes.yaml
```

Alternatively, use the default location at `~/.config/lippycat/nodes.yaml`:

<!-- i18n:skip -->

```bash
lc watch remote
```

Connect with TLS:

<!-- i18n:skip -->

```bash
lc watch remote -P processor.example.com:55555 --tls-ca ca.crt
```

Connect with mutual TLS:

<!-- i18n:skip -->

```bash
lc watch remote -P processor.example.com:55555 --tls-ca ca.crt --tls-cert client.crt --tls-key client.key
```

For local testing:

<!-- i18n:skip -->

```bash
lc watch remote -P localhost:55555 --insecure
```

## Node File Configuration {#node-file-configuration}

Use `--processor` (`-P`) when you want to connect to a single processor or tap node directly. Use `--nodes-file` when you want the TUI to load one or more processors from YAML at startup. You can provide both; the TUI will queue connections from both sources.

The nodes file tells the TUI which processors and hunters to connect to.

### File Location {#file-location}

The TUI searches for `nodes.yaml` in this order:

1. Path given by `--nodes-file`
2. `~/.config/lippycat/nodes.yaml`
3. `./nodes.yaml` (current directory)

### Format {#format}

<!-- i18n:skip -->

```yaml
processors:
  - name: main-processor
    address: processor.example.com:55555
    tls:
      enabled: true
      ca_file: /etc/lippycat/certs/ca.crt
      cert_file: /etc/lippycat/certs/client.crt
      key_file: /etc/lippycat/certs/client.key
      skip_verify: false

  - name: backup-processor
    address: 192.168.1.101:55555
```

### Configuration Fields {#configuration-fields}

| Field                | Required | Description                                  |
| -------------------- | -------- | -------------------------------------------- |
| `name`               | Yes      | Display name for the node                    |
| `address`            | Yes      | Address in `host:port` format                |
| `tls.enabled`        | No       | Enable TLS for this node                     |
| `tls.ca_file`        | No       | CA certificate path                          |
| `tls.cert_file`      | No       | Client certificate path (mTLS)               |
| `tls.key_file`       | No       | Client private key path (mTLS)               |
| `tls.skip_verify`    | No       | Skip certificate verification (testing only) |
| `subscribed_hunters` | No       | List of hunter IDs to subscribe to           |

Each node can have its own TLS configuration, allowing mixed environments (e.g., production with mTLS, dev with insecure).

## TUI Navigation {#tui-navigation}

### Global Keys {#global-keys}

| Key                     | Action                                                             |
| ----------------------- | ------------------------------------------------------------------ |
| `Tab`                   | Switch between tabs                                                |
| `Alt+1` through `Alt+5` | Jump to tab (1=Capture, 2=Nodes, 3=Statistics, 4=Settings, 5=Help) |
| `Space`                 | Pause/resume packet display                                        |
| `q` / `Ctrl+C`          | Quit                                                               |
| `?`                     | Help                                                               |

### Packet View {#packet-view}

The packet list and detail panel include decoded, credential-redacted RADIUS
metadata received from hunters and tap nodes; RADIUS does not require a separate
watch subcommand.

The DNS queries view groups counts by domain. Response-time averages use only responses marked as correlated by source analysis; matching transaction IDs or display timestamps do not establish a pair. Uncorrelated responses still count as responses but do not contribute to the response-time average.

| Key                   | Action                    |
| --------------------- | ------------------------- |
| `j` / `k` / `↑` / `↓` | Navigate packets          |
| `g` / `Home`          | Jump to first packet      |
| `G` / `End`           | Jump to last packet       |
| `Enter`               | View packet details       |
| `Ctrl+S`              | Save packets to PCAP file |

When a live packet carries a verified decoding recipe, the packet view uses the decoded result and `Ctrl+S` saves the original capture record. For example, a VXLAN packet can display inner endpoints while PCAP retains the outer frame. Each PCAP file uses a single physical link type.

### Nodes View {#nodes-view}

Received node labels display on one line. Node selection and operations use the registered identifiers and addresses.

| Key                    | Action                                      |
| ---------------------- | ------------------------------------------- |
| `↑` / `↓` or `j` / `k` | Navigate node list                          |
| `Enter`                | Connect to processor / edit input           |
| `s`                    | Open hunter subscription selector           |
| `d`                    | Unsubscribe from hunter or remove processor |
| `Esc`                  | Close modal / exit input                    |

### Calls View (VoIP) {#calls-view-voip}

| Key       | Action            |
| --------- | ----------------- |
| `j` / `k` | Navigate calls    |
| `Enter`   | View call details |

## Nodes Tab {#nodes-tab}

The Nodes tab shows connected processors and their hunters in a tree view:

<!-- i18n:skip -->

```
┌─ Nodes ────────────────────────────────────────────┐
│                                                    │
│  Processor: main-processor (192.168.1.100:55555)   │
│  ├─ edge-hunter-01 (10.0.1.10)                     │
│  │  Status: ACTIVE | Packets: 1,234 | Dropped: 0   │
│  │  Interfaces: eth0                               │
│  │                                                 │
│  └─ edge-hunter-02 (10.0.1.11)                     │
│     Status: ACTIVE | Packets: 5,678 | Dropped: 2   │
│     Interfaces: eth1, wlan0                        │
│                                                    │
│  [Enter node address to add...]                    │
└────────────────────────────────────────────────────┘
```

Each hunter displays:

- **Status**: ACTIVE, IDLE, or DISCONNECTED
- **Packets**: captured, matched, forwarded, dropped
- **Active filters**: number of filters applied
- **Interfaces**: network interfaces being monitored
- **Last heartbeat**: age since registration, refreshed by processor receipt of an accepted heartbeat or packet activity

Remote Statistics includes **Hunter health** for each source: **Reported health** and **Processor selection**, with selection state, reason and active/attempt endpoint. Sources marked as not yet having reported statistics show `Awaiting source statistics`; a heartbeat without statistics can still report valid health. Absent selection details are unavailable. Selection describes transport setup, not proof of source activation or current capture authority. `WARNING` may indicate pending setup, retries or blocked authority as well as pressure; terminal/source faults remain `ERROR`, including during shutdown; otherwise shutdown reports `STOPPING`.

The displayed last-heartbeat time is initialized at registration, then refreshed by accepted heartbeats or validated network packet ingress owned by that exact registration. Delayed processing and local custody replay do not refresh contact or a replacement registration. Relayed packets refresh only their authenticated immediate relay, not a same-ID hunter named as the capture origin. Sender timestamps are diagnostic, not freshness authority. Stale detection and cleanup use the processor’s local monotonic receive clock; existing intervals and timeouts are unchanged. Network activity can refresh contact without a new source health or statistics report, so a recent value does not prove fresh source statistics or capture authority.

Processor-owned hunter received counts measure packet products accepted at direct ingress, separately from source-reported cumulative statistics and processor processing totals. Reliable ingress counts newly committed nonduplicate products before local processing; accepted duplicates, empty batches and loss-only controls prove contact with zero new products. Refused custody adds no products. Central proxies record validated downstream contact before waiting for the upstream and add no local products; contact does not imply central acceptance. Local replay still contributes to processor processing totals, without changing hunter receipt counts or source health.

Processor status, topology, CLI JSON and the remote TUI expose **Last received batch report** separately for each receiving processor. Nodes shows the selected receiver; Statistics shows each receiver separately. Reports retain the immediate peer, original source/session/capture identity, route-local sequence, ingress-owner epoch, sender creation time and receiver arrival time. A native tap reports local handoff without a network hop. No report means unavailable on an older processor; a supported empty collection means no batch report has been received. A latest batch without source statistics shows those statistics as unavailable. Registration or capture-activation replacement retires the old report owner.

These are alternative cumulative source snapshots, not packet increments or current heartbeat statistics. Do not sum reports, repeated polls, duplicates or epochs, or derive loss rates or source health from them. Source counter epoch and saturation remain distinct from the ingress-owner epoch. Queue gauges are approximate: explicit available includes measured zero capacity, explicit unavailable means no sampled owner, and absent availability remains unknown. Buffer-usage availability additionally requires a valid positive-capacity sample. The receiver stores known diagnostic fields without packet bytes, policy proofs or opaque unknown statistics.

The optional `packet_queues` report supplies version `2` queue and reservation observations in source heartbeat statistics and sealed batch statistics. Processor status, topology, CLI JSON and remote Nodes/Statistics preserve them separately; native tap reports its actual local owners. Readers also accept version `1` reports with their original two-population forwarding equation. Each present owner needs a nonempty `owner_epoch`. Missing owners, unsupported versions and invalid gauges are unavailable in interpreted views; a measured empty queue remains zero, including zero capacity without a percentage. Capture lanes and output count approximate packet slots; `batch_queue` counts approximate channel slots in batches. Partial collector and sender-held slots are outside these channel populations.

Nodes shows `-` before the first source heartbeat, `0` for a measured zero, and `≥` for a saturated packet counter. Statistics marks processor and fleet totals as partial when some sources have yet to report. Saturated totals are lower bounds. Capture-lane occupancy is shown for its reporting owner, and current heartbeat and received-batch views keep separate snapshots.

In version 2, `packet_queues.holdings_available` distinguishes measured no active owners from unavailable or older reports. Typed rows show held packet references and batch holdings in producer staging (partial batches and sealed batches awaiting admission or retirement), dequeued sending, reliable replay, receipt verification and native processing. Registry epochs identify role aggregates across current, candidate and retiring owners; owner counts and capacities come from the actual contributing instances. Missing capacities are unavailable, while explicit zero is measured zero. Copies may overlap within and between roles; these counts are neither unique original-packet counts nor byte totals. The shared forwarding reservation remains the unique backing, replay-credit and metadata allowance observation. These samples do not affect selection, custody or flow control.

`input_payload` reports per-record reserved bytes through pending admission and merger handoff; its regular reservation is a subset. `forwarding_payload` reports shared reserved bytes through final release, split into deduplicated backing intervals, disk replay credit and a conservative scalar-preparation/metadata allowance. In version `2`, `metadata_bytes` must be present, including zero; reserved bytes equal backing plus credit plus metadata allowance in one locked pool sample. Version `1` requires absent `metadata_bytes` and reserved bytes equal backing plus credit. Input and forwarding reservations overlap: never add them or their limits into a memory total. The metadata allowance is not measured object size; these observations do not describe arbitrary parser scratch, heap or RSS. Each capture buffer, input pool, forwarding pool and batch channel retains its own epoch; route replacement cannot restart an unchanged owner.

Queue publication only samples owners. It does not dequeue work, expire state, authorize capture, acknowledge custody or change health and flow control. A stats-bearing heartbeat without the optional report clears its availability; a health-only heartbeat retains the existing statistics. Received batches retain their sealed observations, including during replay, rather than acquiring a later heartbeat sample. Older peers can ignore the added fields; reliable retention must preserve the original authenticated bytes. Known fields from future versions remain visible in JSON, while opaque unknown diagnostic bytes are excluded from new receiver projections. The legacy `buffer_bytes` field keeps its existing meaning and cannot substitute for these qualified scopes.

Receiver arrival records actual network receipt or native handoff, not later validation, local custody replay, polling or output settlement. Monotonic arrival ordering prevents delayed validation from replacing a newer received report; displayed times remain absolute UTC. Sender creation time and route sequence do not order heartbeat samples. Best-effort replay qualification is unknown. Reliable reports distinguish historical from sender-declared current input; this declaration grants no new capture authority. Duplicate status is known only after local reliable custody acceptance, and remains unknown at proxies. Report publication changes no heartbeat counters, statistics availability, liveness, readiness or flow control.

The `selection_revalidation_rejected_packet_products` counter measures queued selected packet products terminally refused by a captured local selection check without signed or learned authority evidence, or by a typed ordinary selection check with no surviving original selection. Captured checks can include continuing association authority. Initial selection misses, malformed evidence, opaque authority or artifact validation failures, resource or queue refusal, send failure and retirement are excluded. This cumulative counter shares `counter_epoch` and its saturation marker. It is a classified subset of `batch_channel_drops` and reported drops: never add it again or sum heartbeat and received-batch snapshots. Missing means unavailable; present zero is measured. Batches retain their publication snapshot; later revalidation affects future source snapshots without rewriting an earlier batch.

**Observed-capture boundary refused attempts** appears per hunter in Nodes/Statistics and separately in each receiver’s last received batch report as `observed_capture_boundary_refused_attempts`. It counts pre-callback lifetime or policy gate refusals in attempt units; repeated validity probes count separately and retained-packet cardinality is unknown. It is a nonadditive subset of legacy mixed drop totals, not packet products or unique packet loss. Source epoch and shared overflow remain independent of receiver report ownership. Missing, including native handoff, is unavailable; present zero is measured. Refusals after a batch was sealed appear in later snapshots without rewriting it. Never sum reports, repeated polls or heartbeat alternatives, or derive packet-loss rates, custody or health from this diagnostic.

Nodes displays kernel decision counters per domain and the kernel evidence-loss total separately, with their own map-set epoch and overflow qualification. The `kernel_counters` and `kernel_loss_counters` metadata remain independent of controller, reader, clock and source-counter metadata. Missing, failed, empty-epoch or future-version measurements are unavailable; qualified zero is measured. Reason counts can overlap and must not be summed into fleet packet loss or used to derive loss rates, freshness, health or custody. Polling does not reset the raw loss-change baseline used by correlation maintenance.

Processor status, topology, CLI JSON and remote Nodes/Statistics expose `packet_work_counters` and `packet_receipt_counters` separately from source statistics. Work counters use one processor-construction `counter_epoch`, preserved across upstream route and stream changes. `processed_packet_products` counts actual processing, including native tap and local retained replay. `upstream_handed_off_packet_products` counts successful whole-message upstream sends, including repeated work; it proves neither custody nor unique delivery. The legacy processor totals are the same observations and must not be added again.

Receipt counters belong to the exact current direct packet registration and have their own epoch. `accepted_packet_products` counts accepted ingress products; reliable duplicates and loss-only controls add zero while still proving contact. Refused, stale or canceled ingress adds none. Local processing and restored custody replay cannot update this count or source contact. Re-registration replaces its epoch and resets its count and overflow marker. Event-mode registrations and native virtual hunters have no network receipt counter. Source heartbeat epochs, saturation and availability remain independent.

Counter metadata version `1` with a nonempty epoch qualifies measured zero and false. Missing metadata, an empty epoch or an unsupported version remains unavailable. Counts saturate at `MaxUint64` (`18446744073709551615`) after overflow, with sticky lower-bound markers; exactly reaching the maximum is still exact. Processing and upstream handoff have independent overflow markers. Polls and topology copies are observations, not increments. These counters do not form fleet capture or loss totals, loss rates, source health or flow-control decisions.

`forwarding_counters` reports packet-drop attempts and event-loss observations independently of work, receipt and source counters. Processor status carries it under `upstream_route`; topology and CLI JSON also expose it for each receiver. Its own version 1 and nonempty `counter_epoch` qualify measured zeros and false markers. One processor construction owns the epoch across upstream manager, router and stream replacements; restart creates a new epoch. Standalone upstream managers own separate lifetimes. Retained-data recovery does not reconstruct these diagnostic counts.

`dropped_batch_attempts` counts rejected or discarded packet batch attempts; `dropped_packet_products` counts the products in those attempts. Empty batches may add one attempt and zero products, and repeated attempts may count again. The legacy route drop fields mirror these observations. The five event-loss observation counters retain their capture, analysis, queue, unsupported-kind and transport boundaries; dispatch and buffer kinds share the queue observation. These can include relayed loss reports and do not establish unique final losses. Each counter has an independent sticky overflow marker: exact `MaxUint64` remains exact, while positive overflow means at least the displayed count. Missing, empty-epoch or future-version metadata is unavailable. Never add these observations to source loss totals or derive rates, health, flow control or custody from them. Native tap retains its existing event-loss projections and keeps observed event overflow visible across router replacement; packet-drop overflow does not mark capture counters.

The `rtp_ownership_unresolved`, `rtp_ownership_ambiguous` and `identity_inheritance_suppressed` fields count cumulative attribution outcomes within the source `counter_epoch`; they are not additional packet-loss counters. Hunter VoIP handlers and scoped domains record outcomes directly into the run collector, so replacing capture passes or forwarding managers cannot reset totals or require another packet to report the final outcome. Native tap keeps the same source lifetime. Counts saturate with the existing sticky source overflow marker: exact `MaxUint64` alone is not overflow. Resolved RTP adds no exceptional outcome. Attribution diagnostics do not change direct packet selection, inherited authority, custody, rates, health or flow control.

`sip_retry.counters` qualifies the five retry diagnostics within one call-aggregator lifetime. Retries seen, recovered calls, window expiries, rejected attempts and rejected media keep their existing observation units. Call cleanup or retry-state reset does not reset these counters; a new aggregator has a new epoch. `pcap_writer.writer_counters` separately qualifies writer-manager finalization reasons, suppressed late packet products, filename collisions and callback failures. `pcap_writer.lifecycle_counters` qualifies only tombstone capacity evictions in the shared registry. A replacement writer sharing that registry starts a new writer epoch while retaining the registry epoch and eviction count.

For these diagnostic owners, version 1 and a nonempty `counter_epoch` qualify measured zero and a false overflow marker. Exact `MaxUint64` alone remains exact; positive overflow clamps the count and sets the owner’s sticky `counters_saturated` marker. Missing metadata, an empty epoch or a future version is unavailable. Active writers and tombstones remain current gauges, independent of counter overflow. Status, heartbeat, topology, CLI JSON and remote Nodes/Statistics preserve the separate owner observations; native tap also retains PCAP metadata in its virtual-hunter snapshot. These diagnostics do not change call generations, retry deadlines, authorization, late-packet suppression, finalization, custody, loss rates, health or flow control. Never add component counters to capture or packet-loss totals.

`tcp_counters` independently qualifies the seven TCP SIP diagnostics for one capture run: established idle retentions, pre-rearm discarded chunks, rejected rearm chunks, rearm keepalive chunks, orphan controls, rejected controls and replacement-dropped bytes. Hunter and native tap retain one owner across protocol domains, reassembly shards and capture-pass replacements; a new run has a new epoch. Local TUI captures use separate owners, so restarting one capture or resetting the legacy process-wide debug metrics cannot reset another owner. Version 1 and a nonempty epoch qualify measured zero; absent, empty-epoch or future-version metadata is unavailable. Exact `MaxUint64` remains exact; positive overflow clamps counts and sets only this owner’s sticky lower-bound marker. Heartbeats, status, topology, CLI JSON and remote Nodes/Statistics preserve these observations without changing the source epoch or overflow marker. Retentions, chunks, controls and bytes retain separate units: never sum them as packet losses or derive rates, health, custody or flow control from them.

Remote Statistics shows **Reliable packet custody** per hunter: spool state, local and acknowledged sequence frontiers, retained records/bytes, pending loss ranges and oldest retained age. No-owner, unavailable and restored-unknown states remain explicit; an empty queue differs from a known zero age. Faulted or closed snapshots are last-known values. There is no fleet custody sum, and the compatibility `replayed` counter is omitted from this view.

The custody view scopes values by producer, destination and receipt scope, and shows **Delivery counter epoch** with batch/packet-product attempts, repeats, unclassified attempts, committed acknowledgements, exact duplicate receipts and separate loss-only counters. Missing delivery counters or a missing epoch remain unavailable; a valid epoch can report zeros. Epochs are local to one hunter construction, not restored history. There are no fleet counter sums or derived loss rates.

In remote Statistics, **Hunter stage losses** shows **Capture**, **Analysis**, **Queue**, **Unsupported kind**, and **Transport** for each hunter and its processor owner. A reported snapshot includes zeros as `0`. Missing stats show `Stage counters: unavailable`; an explicit no-report state shows `Stage counters: unavailable (source not reported)`. Older peers without source availability information show `Source availability: unknown (received snapshot)` alongside any received values. Availability does not prove freshness or capture generation. Stage counts can overlap and use different units; Analysis counts reported analysis opportunities or refusals. Do not sum these counters as packet loss or derive loss percentages or node health from them. They are separate from TUI detail-feed sampling and queue losses.

The optional `packet_analysis_lost_original_records` counts unpublished originals lost during native HTTP, email and TLS analysis in hunter packet mode. Reporting sources can publish zero. Other profiles and older sources omit the field. The count shares the source epoch and saturation marker. Processor status, Nodes and Statistics show the latest source report. Received-batch views keep the saved source snapshot. Older hunters can include these originals in `queue_losses`. On upgraded hunters, `queue_losses` reports event dispatcher and sink losses.

The batch queue refusal line reports `batch_queue_refused_packet_products` in packet-product envelopes over the source statistics lifetime. It isolates final bounded best-effort queue admission refusals, including failed overflow encoding or writes, from the legacy mixed processing/delivery aggregate `batch_channel_drops`. Successful spill, policy rejection, pre-queue preparation failure, stream-send failure and retirement are excluded. An absent value is unavailable; a reported zero is measured. `MaxUint64` (`18446744073709551615`) is a saturated lower bound. This subset is already included in reported drops and must not be added again; heartbeat and packet-batch snapshots must not be summed.

**Send-error packet products** shows `send_error_packet_products` for the selected hunter in Nodes and per hunter in Statistics. It counts products passed to a failed whole-message best-effort send, with uncertain remote outcome; it is a nonadditive legacy-drop subset, not unique packet loss. Unreported sources, older peers and native tap handoff remain unavailable rather than measured zero. Received-batch reports show the sender’s saved snapshot separately for each receiving processor; they do not replace current heartbeat statistics. Neither repeated snapshots nor the same source reported by several receivers form a fleet total. Source epoch and saturation remain visible; this diagnostic does not change loss ratios, health, custody or flow control.

`best_effort_handed_off_packet_products` counts packet-product envelopes in successful whole-message best-effort sends. It is cumulative within the source statistics epoch across route replacement; repeated sends can count the same original again. It proves local handoff, not unique remote acceptance or durable custody. Reliable delivery, native tap and older peers report this value as unavailable. An active best-effort owner can report measured zero. The legacy forwarded total keeps its profile-dependent meaning; do not add it to this diagnostic or compare it as a common completion stage across profiles. Heartbeat and received-batch snapshots remain separate observations.

**Prequeue boundary refused packet products** shows initial forwarding validation refusals in Nodes, Statistics and received-batch reports. Hunters include the count in legacy drops. Native protocol taps with a retained packet publisher report initial selection refusals independently of their legacy drop totals. Both use the source counter epoch. A source that measures this stage can report zero.

**Queued-boundary refused packet products** shows `queued_boundary_refused_packet_products` in Nodes and per source in Statistics, separately from ordinary selection revalidation. It counts queued envelopes terminally refused by opaque authority or evidence validation, without inferring revocation or unique packet loss. Hunter and native tap can report measured zero; older missing values remain unavailable. The stage is already included in legacy drops. Current heartbeat observations and receiver-scoped saved batch observations remain independent, with source epoch and saturation visible; never sum repeated reports or derive health, custody or flow control from them.

Nodes and Statistics show reliable packet custody counters for each terminal processor that reports them. The receiver epoch applies to newly committed products, processing checkpoints, duplicates and late observations. Each processor keeps its own counts. Older peers may show the earlier receiver counters with the committed count unavailable.

The capture queue retirement line shows `capture_queue_retired_packet_products`, independently of selected forwarding retirement. Reported zero is measured; missing legacy values remain unavailable, with partial sums labeled accordingly. This counter is not added to reported drops. See [capture totals](operations.md#capture-totals) for its exact ownership boundary.

The retirement line reports `retirement_discards` separately from batch delivery drops, including admitted envelopes abandoned in a best-effort route’s transient disk buffer after its producer and sender join. Shared memory queue batches remain available to a successor route. It shows `N/A` when no values are available and marks the observed sum as partial when some source values are unknown. A partial sum covers only reporting sources; absent legacy fields are not measured zeros. When several processors report the same source with the same counter epoch, the sum uses the highest cumulative value. When a source has reports with different or unknown epochs, its values appear in the detail view only. This counter is already included in reported drops and must not be added again.

Reported drops per captured record is a pressure heuristic: the received legacy drop count divided by the captured-record count, expressed per hundred captured records. It is not a unique packet-loss percentage; the populations can differ and the value can exceed 100%. Only available source snapshots with a positive captured-record denominator contribute to the displayed ratio. Zero captured records, explicitly unreported sources and unavailable snapshots do not mean measured zero loss. Older peers can supply a received ratio while source availability remains unknown. A fleet ratio identifies how many sources contributed; an overflowing aggregate is unavailable. These are cumulative snapshots for their reporting lifetimes, not per-second or sliding-window rates.

Fleet packet counts, drop pressure and load distribution use one snapshot per hunter. For repeated reports with one known `counter_epoch`, Statistics uses a report that contains all the highest cumulative packet counts. Repeated reports with different or unknown epochs, or with no single report containing those counts, remain in per-processor details. Fleet packet coverage is partial when a source is omitted.

Kernel/backend drop observations, capture-buffer refusals, analysis/transport outcomes and TUI detail-feed losses remain separate diagnostics. Their populations can overlap; the Statistics view does not present their sum as a total packet-loss percentage. TUI detail retention uses its own accepted detail-feed population and describes visible rows, not network capture completeness.

### Change Cues {#node-change-cues}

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

Fleet Statistics shows how many hunters contributed to CPU and RSS summaries. Its finite memory pressure ratio uses only hunters with available RSS and a positive finite limit. RSS from unlimited hunters still contributes to the RSS total. A hunter with no usable resource sample contributes no value to these summaries.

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

### Adding Nodes Interactively {#adding-nodes-interactively}

You can add nodes without editing the nodes file:

1. Navigate to the Nodes tab (`Alt+2`)
2. Select the input field and press `Enter`
3. Type the processor address (e.g., `192.168.1.100:55555`)
4. Click **Confirm** or press `Enter` to connect; **Cancel** closes the add-node dialog. Click the address field to focus it.

## Hunter Subscription Management {#hunter-subscription-management}

By default, connecting to a processor streams packets from all its hunters. Hunter subscriptions let you focus on specific network segments.

### Subscribing to Hunters {#subscribing-to-hunters}

Select a processor in the Nodes tab and press `s`. Click hunter checkboxes or their labels to toggle subscriptions, or navigate with `↑` / `↓` and toggle with `Space`. **All** and **None** change the entire list. Choose **Confirm** (or press `Enter` while the list has focus) to apply; **Cancel** or `Esc` discards changes. Confirming an empty selection subscribes to no hunters.

### Unsubscribing {#unsubscribing}

- **Single hunter**: Navigate to the hunter and press `d`
- **All hunters**: Open the selector (`s`), deselect all, confirm

### Benefits {#benefits}

- Reduces bandwidth — only subscribed hunters stream packets to your TUI
- Focus on specific segments without noise from others
- Multiple TUI clients can have independent subscriptions to the same processor

## Filter Management {#filter-management}

The TUI provides interactive filter management for connected processors and their hunters. Filters control which traffic hunters capture and forward — they are the primary mechanism for targeting specific calls, domains, or hosts across a distributed deployment. Filters can be applied globally (all hunters) or targeted to specific hunters.

### Managing Filters from the TUI {#managing-filters-from-the-tui}

From the Nodes tab, press `f` to open the filter management view. This lets you:

- **View active filters** on the connected processor
- **Create new filters** with type and pattern
- **Enable/disable filters** without deleting them
- **Delete filters** you no longer need

Click a filter row to select it, then use **Edit** or **Delete**; clicking its checkbox toggles its enabled state without opening the editor. **New** creates a filter and **Close** leaves the manager. Search, Type, and Status are clickable; **Clear search** removes the search text. Deletion requires confirmation.

In the editor, click text fields, type choices, the enabled checkbox, or hunter targets. **Save** validates and submits the draft; **Cancel** discards it. The target selector offers only compatible hunters, with **All**, **None**, **Confirm**, and **Cancel** controls. Cancelling target selection preserves the parent draft. An empty filter target list means all compatible hunters; this differs from an empty packet subscription, which receives nothing.

Filter changes take effect immediately — the processor pushes updated filters to all connected hunters.

The interactive editor handles the simple VoIP, DNS, TLS, HTTP, email, and
universal filter types. It can display and delete existing RADIUS filters, but
creating, editing, enabling, disabling, or revising them requires `lc set filter`
so their structured scope and revision data are preserved.

### Filter Types {#filter-types}

The TUI editor supports VoIP, DNS, TLS, HTTP, email, and universal filters.
RADIUS creation and modification remain CLI/YAML-only. See
[Appendix E: Filter Type Reference](../appendices/filter-reference.md) for the
complete CLI-managed type list.

### CLI Alternative {#cli-alternative}

For scripted or batch filter operations, use the CLI commands instead (see [CLI Administration](cli-admin.md)):

List current filters:

<!-- i18n:skip -->

```bash
lc list filters -P processor:55555 --tls-ca ca.crt
```

Create a filter:

<!-- i18n:skip -->

```bash
lc set filter -P processor:55555 --tls-ca ca.crt \
  --type sip_user --pattern "alicent@example.com"
```

Show filter details:

<!-- i18n:skip -->

```bash
lc show filter --id myfilter -P processor:55555 --tls-ca ca.crt
```

Delete a filter:

<!-- i18n:skip -->

```bash
lc rm filter --id myfilter -P processor:55555 --tls-ca ca.crt
```

## TLS Configuration {#tls-configuration}

### Command-Line Flags {#command-line-flags}

Use server TLS to verify the processor certificate:

<!-- i18n:skip -->

```bash
lc watch remote -P processor.example.com:55555 --tls-ca ca.crt
```

Use mutual TLS so both sides authenticate:

<!-- i18n:skip -->

```bash
lc watch remote -P processor.example.com:55555 --tls-ca ca.crt --tls-cert client.crt --tls-key client.key
```

Skip verification for an encrypted connection without an identity check (testing only):

<!-- i18n:skip -->

```bash
lc watch remote -P processor.example.com:55555 --tls-skip-verify
```

Disable TLS entirely for testing. Production mode blocks this option:

<!-- i18n:skip -->

```bash
lc watch remote -P localhost:55555 --insecure
```

### Per-Node TLS in Nodes File {#per-node-tls-in-nodes-file}

When connecting to multiple processors with different certificate authorities:

<!-- i18n:skip -->

```yaml
processors:
  - name: production
    address: prod-processor.internal:55555
    tls:
      enabled: true
      ca_file: /etc/lippycat/certs/prod-ca.crt
      cert_file: /etc/lippycat/certs/prod-client.crt
      key_file: /etc/lippycat/certs/prod-client.key

  - name: staging
    address: staging-processor.internal:55555
    tls:
      enabled: true
      ca_file: /etc/lippycat/certs/staging-ca.crt
```

### Config File {#config-file}

TLS defaults can be set in the config file:

<!-- i18n:skip -->

```yaml
watch:
  tls:
    enabled: true
    ca_file: "/etc/lippycat/certs/ca.crt"
    cert_file: ""
    key_file: ""
```

Per-node TLS in `nodes.yaml` overrides these defaults.

## Multi-Node Monitoring {#multi-node-monitoring}

### Multi-Site Deployment {#multi-site-deployment}

<!-- i18n:skip -->

```yaml
processors:
  - name: nyc-processor
    address: nyc-monitor.company.com:55555
    tls:
      enabled: true
      ca_file: /etc/lippycat/certs/ca.crt

  - name: london-processor
    address: lon-monitor.company.com:55555
    tls:
      enabled: true
      ca_file: /etc/lippycat/certs/ca.crt
```

### Network Segmentation {#network-segmentation}

Monitor different zones from a single TUI:

<!-- i18n:skip -->

```yaml
processors:
  - name: dmz-processor
    address: 192.168.1.10:55555

  - name: internal-processor
    address: 10.0.0.50:55555

  - name: guest-wifi-processor
    address: 172.16.0.20:55555
```

### Pre-Selected Hunter Subscriptions {#pre-selected-hunter-subscriptions}

Limit which hunters you receive data from at startup:

<!-- i18n:skip -->

```yaml
processors:
  - name: main-processor
    address: processor.example.com:55555
    subscribed_hunters:
      - "edge-hunter-01"
      - "edge-hunter-03"
```

## Troubleshooting {#troubleshooting}

### "Failed to connect to node" {#failed-to-connect-to-node}

Verify that the processor is running and listening:

<!-- i18n:skip -->

```bash
ss -tlnp | grep 55555
```

Test network connectivity:

<!-- i18n:skip -->

```bash
nc -zv processor-host 55555
```

Check firewall rules:

<!-- i18n:skip -->

```bash
sudo iptables -L -n | grep 55555
```

### No Packets Displayed {#no-packets-displayed}

- Check that hunters are actually connected to the processor: `lc list hunters -P processor:55555 --tls-ca ca.crt`
- Verify traffic exists on the hunter's interface: `sudo tcpdump -i eth0 -c 10`
- Check if you're subscribed to any hunters (press `s` in Nodes tab)
- Try without BPF filters to rule out over-filtering

### Frequent Disconnections {#frequent-disconnections}

- Check network stability: `ping -c 100 processor-host`
- Monitor processor resource usage: `top -p $(pgrep lippycat)`
- Increase system connection limits: `ulimit -n 4096`
- Review processor logs for errors

## Performance Notes {#performance-notes}

The remote TUI is lightweight — it only renders data, not capture:

| Resource | Typical Usage                      |
| -------- | ---------------------------------- |
| CPU      | ~1-5% (display rendering)          |
| Memory   | ~50-100MB (depends on buffer size) |
| Network  | Minimal (receives processed data)  |

Adjust `--buffer-size` to control memory usage (default: 10,000 packets).

### Recommended Limits {#recommended-limits}

- **Processors per TUI**: 5-10 for responsive UI
- **Total hunters visible**: 50-100 depending on network latency
