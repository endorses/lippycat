# Central Aggregation with `lc process` {#central-aggregation-with-lc-process}

Processors are the central hub of the distributed architecture. They receive packets from hunters, perform protocol analysis, write PCAP files, and serve TUI clients for real-time monitoring. This chapter covers everything you need to run a processor.

## Processor Basics {#processor-basics}

### Starting a Processor {#starting-a-processor}

A processor needs a listen address and TLS certificates:

Minimal processor with TLS:

<!-- i18n:skip -->

```bash
lc process --listen :55555 \
  --tls-cert server.crt --tls-key server.key
```

Processor with PCAP writing:

<!-- i18n:skip -->

```bash
lc process --listen 0.0.0.0:55555 \
  --write-file /var/capture/packets.pcap \
  --tls-cert server.crt --tls-key server.key
```

For local testing without TLS:

<!-- i18n:skip -->

```bash
lc process --listen :55555 --insecure
```

Hunters connect to the processor automatically. No configuration is needed on the processor side to accept a specific hunter — any hunter with the correct TLS credentials can connect.

### Packet and Event Producers {#packet-and-event-producers}

A processor can accept packet-mode and event-mode nodes at the same time.
Packet mode is the default and remains processor-authoritative: raw packets are
available for PCAP, packet views, virtual interfaces, and central analysis.
Event mode is opt-in and edge-authoritative: normalized metadata is accepted
from the producer without raw packet bytes or file content, and the processor
does not create a second canonical event stream for that session.

`lc process` is protocol-neutral and therefore has no protocol subcommands.
Packets and metadata from `hunt radius` and `tap radius` use the same ingestion,
PCAP, structured-log, and TUI paths as other supported protocols. RADIUS capture
selection is enforced at the producer; processor-managed filters are distributed
to compatible RADIUS hunters. The processor displays and logs a
credential-redacted projection. See
[RADIUS capture and POI](../part5-advanced/radius.md) for distributed scope and
optional LI delivery requirements.

For legacy raw RADIUS without a usable observation, the processor correlates transactions within the receiving stream and the checked physical capture path. A verified capture session with a known capture epoch can continue across a stream reconnect. Records with an unavailable path can still appear in ordinary output without a request association.

Registration negotiates the event API, kinds, stateful-analysis profile,
enrichment, and limits. An incompatible request is rejected unless the producer
explicitly allows visible packet fallback. This lets older packet-only nodes
coexist with newer event-capable nodes without silently weakening an event-mode
privacy policy.

A **Write-Ahead Log (WAL)** is a durable journal. In reliable event-ingress mode,
the processor writes received events to this journal before acknowledging them
to the producer. This allows those events to be recovered after a processor
crash. See the [Glossary](../appendices/glossary.md).

Reliable ingress acknowledges recoverable WAL admission; memory-only ingress
acknowledges queue admission and can lose acknowledged events on processor
crash. At-least-once ingress is deduplicated by producer/session/event identity,
while sink pressure and transport loss remain separately observable. Protect
the WAL and metadata outputs as sensitive evidence and use TLS/mTLS and
least-privilege authorization.

With `event_stream_registration_version` set to `1`, each ordinary event stream presents the generation issued at registration. The sender waits for confirmation before offering a retained batch. When a registration is replaced, an old stream or a delayed `Open` can return `ABORTED`. The sender retries under a fresh registration. With version `0`, an updated receiver binds the stream to the registration current when `Open` arrives. A delayed legacy request can therefore bind to a replacement with the same peer and profile.

With an empty `processor.relay_origins` map, registered event relays can forward ordinary events from other sources. Once the map has entries, a relay may forward its own events and events from the origins listed for it. Several relays may carry the same source and producer session concurrently. `ReportEventLosses` requires explicit delegation for another source. Authenticated raw packet relays require explicit delegation for each packet origin.

Event producers and processor relays negotiate `loss_report_version: 1` during registration. This enables `ReportEventLosses` to carry an immutable original loss-only batch while `PAUSE` blocks ordinary event sending, even with earlier payload retained. Its receipt acknowledges only that report: it advances no ordinary batch/event frontier or cumulative ACK and removes no sender spool record. The original carrier remains pending and is sent unchanged in ordinary order after `RESUME`; only an ordinary cumulative ACK retires it. Reports do not release data admission or reset its `SLOW` timer. Peers selecting version `0` retain ordered loss delivery and provide no independent loss progress through `PAUSE`.

See [Event loss reports during PAUSE](../part4-administration/operations.md#event-loss-reports-during-pause) for receiver storage, counters and upgrade limits.

### Key Flags {#key-flags}

| Flag                     | Default  | Description                                   |
| ------------------------ | -------- | --------------------------------------------- |
| `-l, --listen`           | `:55555` | Listen address for hunter and TUI connections |
| `-I, --id`               | hostname | Processor identifier                          |
| `-m, --max-hunters`      | 100      | Maximum concurrent hunter connections         |
| `--max-subscribers`      | 100      | Maximum TUI subscribers (0 = unlimited)       |
| `-s, --stats`            | true     | Display periodic statistics                   |
| `-d, --enable-detection` | true     | Enable protocol detection on received packets |

### Hunter Management {#hunter-management}

When hunters connect, the processor:

1. Registers the hunter and assigns it to the connection pool
2. Starts receiving packet batches via gRPC streaming
3. Sends heartbeat responses with flow control signals
4. Distributes active filters to the hunter

Hunter health is monitored via heartbeats (5-second interval). Stale hunters are cleaned up after 5 minutes without processor-observed heartbeat or packet activity.

New hunters offer heartbeat generation version `1`. A compatible processor selects version `1` and issues an opaque 32-byte token for that registration. Every heartbeat echoes the token; the stream keeps one hunter ID and token, with only one active heartbeat stream per registration. A heartbeat with a wrong or obsolete token, including a delayed first heartbeat from an old registration, is rejected before health or statistics change. Malformed or unsupported negotiation fails closed. The private, ephemeral token correlates stream ownership; it does not replace authentication or capture authorization.

Version `0` with an empty token remains an explicit legacy compatibility mode; a new hunter logs `WARN` when it is selected. A new processor pins an established legacy stream to its original registration and refuses it after replacement, but a delayed first legacy heartbeat remains unfenced. Legacy compatibility therefore does not provide the negotiated generation guarantee. Heartbeat fencing changes no packet custody or event delivery contract.

The displayed last-heartbeat time is initialized at registration, then refreshed by accepted heartbeats or validated network packet ingress owned by that exact registration. Delayed processing and local custody replay do not refresh contact or a replacement registration. Relayed packets refresh only their authenticated immediate relay, not a same-ID hunter named as the capture origin. Sender timestamps are diagnostic, not freshness authority. Stale detection and cleanup use the processor’s local monotonic receive clock; existing intervals and timeouts are unchanged. Network activity can refresh contact without a new source health or statistics report, so a recent value does not prove fresh source statistics or capture authority.

Processor-owned hunter received counts measure packet products accepted at direct ingress, separately from source-reported cumulative statistics and processor processing totals. Reliable ingress counts newly committed nonduplicate products before local processing; accepted duplicates, empty batches and loss-only controls prove contact with zero new products. Refused custody adds no products. Central proxies record validated downstream contact before waiting for the upstream and add no local products; contact does not imply central acceptance. Local replay still contributes to processor processing totals, without changing hunter receipt counts or source health.

Processor status, topology, CLI JSON and the remote TUI expose **Last received batch report** separately for each receiving processor. Nodes shows the selected receiver; Statistics shows each receiver separately. Reports retain the immediate peer, original source/session/capture identity, route-local sequence, ingress-owner epoch, sender creation time and receiver arrival time. A native tap reports local handoff without a network hop. No report means unavailable on an older processor; a supported empty collection means no batch report has been received. A latest batch without source statistics shows those statistics as unavailable. Registration or capture-activation replacement retires the old report owner.

These are alternative cumulative source snapshots, not packet increments or current heartbeat statistics. Do not sum reports, repeated polls, duplicates or epochs, or derive loss rates or source health from them. Source counter epoch and saturation remain distinct from the ingress-owner epoch. Queue gauges are approximate: explicit available includes measured zero capacity, explicit unavailable means no sampled owner, and absent availability remains unknown. Buffer-usage availability additionally requires a valid positive-capacity sample. The receiver stores known diagnostic fields without packet bytes, policy proofs or opaque unknown statistics.

Receiver arrival records actual network receipt or native handoff, not later validation, local custody replay, polling or output settlement. Monotonic arrival ordering prevents delayed validation from replacing a newer received report; displayed times remain absolute UTC. Sender creation time and route sequence do not order heartbeat samples. Best-effort replay qualification is unknown. Reliable reports distinguish historical from sender-declared current input; this declaration grants no new capture authority. Duplicate status is known only after local reliable custody acceptance, and remains unknown at proxies. Report publication changes no heartbeat counters, statistics availability, liveness, readiness or flow control.

The `selection_revalidation_rejected_packet_products` counter measures queued selected packet products terminally refused by a captured local selection check without signed or learned authority evidence, or by a typed ordinary selection check with no surviving original selection. Captured checks can include continuing association authority. Initial selection misses, malformed evidence, opaque authority or artifact validation failures, resource or queue refusal, send failure and retirement are excluded. This cumulative counter shares `counter_epoch` and its saturation marker. It is a classified subset of `batch_channel_drops` and reported drops: never add it again or sum heartbeat and received-batch snapshots. Missing means unavailable; present zero is measured. Batches retain their publication snapshot; later revalidation affects future source snapshots without rewriting an earlier batch.

Processor status, topology, CLI JSON and remote Nodes/Statistics expose `packet_work_counters` and `packet_receipt_counters` separately from source statistics. Work counters use one processor-construction `counter_epoch`, preserved across upstream route and stream changes. `processed_packet_products` counts actual processing, including native tap and local retained replay. `upstream_handed_off_packet_products` counts successful whole-message upstream sends, including repeated work; it proves neither custody nor unique delivery. The legacy processor totals are the same observations and must not be added again.

Receipt counters belong to the exact current direct packet registration and have their own epoch. `accepted_packet_products` counts accepted ingress products; reliable duplicates and loss-only controls add zero while still proving contact. Refused, stale or canceled ingress adds none. Local processing and restored custody replay cannot update this count or source contact. Re-registration replaces its epoch and resets its count and overflow marker. Event-mode registrations and native virtual hunters have no network receipt counter. Source heartbeat epochs, saturation and availability remain independent.

Counter metadata version `1` with a nonempty epoch qualifies measured zero and false. Missing metadata, an empty epoch or an unsupported version remains unavailable. Counts saturate at `MaxUint64` (`18446744073709551615`) after overflow, with sticky lower-bound markers; exactly reaching the maximum is still exact. Processing and upstream handoff have independent overflow markers. Polls and topology copies are observations, not increments. These counters do not form fleet capture or loss totals, loss rates, source health or flow-control decisions.

`forwarding_counters` reports packet-drop attempts and event-loss observations independently of work, receipt and source counters. Processor status carries it under `upstream_route`; topology and CLI JSON also expose it for each receiver. Its own version 1 and nonempty `counter_epoch` qualify measured zeros and false markers. One processor construction owns the epoch across upstream manager, router and stream replacements; restart creates a new epoch. Standalone upstream managers own separate lifetimes. Retained-data recovery does not reconstruct these diagnostic counts.

`dropped_batch_attempts` counts rejected or discarded packet batch attempts; `dropped_packet_products` counts the products in those attempts. Empty batches may add one attempt and zero products, and repeated attempts may count again. The legacy route drop fields mirror these observations. The five event-loss observation counters retain their capture, analysis, queue, unsupported-kind and transport boundaries; dispatch and buffer kinds share the queue observation. These can include relayed loss reports and do not establish unique final losses. Each counter has an independent sticky overflow marker: exact `MaxUint64` remains exact, while positive overflow means at least the displayed count. Missing, empty-epoch or future-version metadata is unavailable. Never add these observations to source loss totals or derive rates, health, flow control or custody from them. Native tap retains its existing event-loss projections and keeps observed event overflow visible across router replacement; packet-drop overflow does not mark capture counters.

The `rtp_ownership_unresolved`, `rtp_ownership_ambiguous` and `identity_inheritance_suppressed` fields count cumulative attribution outcomes within the source `counter_epoch`; they are not additional packet-loss counters. Hunter VoIP handlers and scoped domains record outcomes directly into the run collector, so replacing capture passes or forwarding managers cannot reset totals or require another packet to report the final outcome. Native tap keeps the same source lifetime. Counts saturate with the existing sticky source overflow marker: exact `MaxUint64` alone is not overflow. Resolved RTP adds no exceptional outcome. Attribution diagnostics do not change direct packet selection, inherited authority, custody, rates, health or flow control.

`sip_retry.counters` qualifies the five retry diagnostics within one call-aggregator lifetime. Retries seen, recovered calls, window expiries, rejected attempts and rejected media keep their existing observation units. Call cleanup or retry-state reset does not reset these counters; a new aggregator has a new epoch. `pcap_writer.writer_counters` separately qualifies writer-manager finalization reasons, suppressed late packet products, filename collisions and callback failures. `pcap_writer.lifecycle_counters` qualifies only tombstone capacity evictions in the shared registry. A replacement writer sharing that registry starts a new writer epoch while retaining the registry epoch and eviction count.

For these diagnostic owners, version 1 and a nonempty `counter_epoch` qualify measured zero and a false overflow marker. Exact `MaxUint64` alone remains exact; positive overflow clamps the count and sets the owner’s sticky `counters_saturated` marker. Missing metadata, an empty epoch or a future version is unavailable. Active writers and tombstones remain current gauges, independent of counter overflow. Status, heartbeat, topology, CLI JSON and remote Nodes/Statistics preserve the separate owner observations; native tap also retains PCAP metadata in its virtual-hunter snapshot. These diagnostics do not change call generations, retry deadlines, authorization, late-packet suppression, finalization, custody, loss rates, health or flow control. Never add component counters to capture or packet-loss totals.

`tcp_counters` independently qualifies the seven TCP SIP diagnostics for one capture run: established idle retentions, pre-rearm discarded chunks, rejected rearm chunks, rearm keepalive chunks, orphan controls, rejected controls and replacement-dropped bytes. Hunter and native tap retain one owner across protocol domains, reassembly shards and capture-pass replacements; a new run has a new epoch. Local TUI captures use separate owners, so restarting one capture or resetting the legacy process-wide debug metrics cannot reset another owner. Version 1 and a nonempty epoch qualify measured zero; absent, empty-epoch or future-version metadata is unavailable. Exact `MaxUint64` remains exact; positive overflow clamps counts and sets only this owner’s sticky lower-bound marker. Heartbeats, status, topology, CLI JSON and remote Nodes/Statistics preserve these observations without changing the source epoch or overflow marker. Retentions, chunks, controls and bytes retain separate units: never sum them as packet losses or derive rates, health, custody or flow control from them.

## Output Channels {#output-channels}

Every packet a processor receives can be sent to multiple destinations simultaneously, as shown in {{#figure fig-processor-outputs}}. These output channels are independent — enable any combination:

<!-- i18n:skip -->

<figure id="fig-processor-outputs">

<!-- i18n:skip -->

```mermaid
flowchart LR
    Hunters -->|gRPC| P[Processor]
    P --> PCAP["PCAP Files<br/>(unified, per-call, auto-rotating)"]
    P --> LOGS["Structured Logs<br/>(TSV or JSONL)"]
    P --> TUI["TUI Subscribers<br/>(lc watch remote)"]
    P --> VIF["Virtual Interface<br/>(lc0 → Wireshark, Snort, etc.)"]
    P --> UP["Upstream Processor<br/>(hierarchical forwarding)"]
    P --> Hooks["Command Hooks<br/>(gzip, upload, alerting)"]
    P --> LI["LI Delivery<br/>(X2/X3 to MDF)"]
```

<figcaption>Processor output channels.</figcaption>

<!-- i18n:skip -->

</figure>

| Channel                 | Flag(s)                            | Description                                      |
| ----------------------- | ---------------------------------- | ------------------------------------------------ |
| **Unified PCAP**        | `-w`                               | All packets to a single file                     |
| **Per-Call PCAP**       | `--per-call-pcap`                  | Separate files per VoIP call (SIP + RTP)         |
| **Auto-Rotating PCAP**  | `--auto-rotate-pcap`               | Non-VoIP packets to time/size-rotated files      |
| **Structured logs**     | `--log-dir`                        | Zeek-compatible connection and protocol metadata |
| **TUI subscribers**     | (always on)                        | Real-time streaming to `lc watch remote` clients |
| **Virtual interface**   | `-V`                               | Inject into a tap/tun device for external tools  |
| **Upstream forwarding** | `-P`                               | Forward to another processor (hierarchical mode) |
| **Command hooks**       | `--pcap-command`, `--voip-command` | Run scripts on PCAP close or call completion     |
| **LI delivery**         | `--li-enabled`                     | X2/X3 PDUs to MDF (requires `-tags li` build)    |

`lc tap` supports all the same output channels (see [Standalone Mode with `lc tap`](tap.md)).

The following sections cover each channel in detail. For LI delivery, see [Lawful Interception](../part5-advanced/lawful-interception.md).

### Structured protocol logs {#structured-protocol-logs}

Set `--log-dir` to enable the default normalized `conn`, `dns`, `ssl`, `http`,
`smtp`, `files`, and `radius` streams. Logging is off by default and uses
Zeek-style TSV unless `--log-format json` is selected:

<!-- i18n:skip -->

```bash
lc process --listen :55555 --log-dir /var/log/lippycat \
  --log-streams conn,dns,ssl --tls-cert server.crt --tls-key server.key
```

The default `--log-emit-stage terminal` prevents duplicate files in a processor
hierarchy. Bounded queues protect packet processing, so operators must monitor
drop warnings. See the full [Structured Protocol Logs](../part5-advanced/structured-protocol-logs.md)
guide for schemas, rotation, completeness, SIEM ingestion, and privacy.

## PCAP Writing Modes {#pcap-writing-modes}

Processors support three independent PCAP writing modes. All three can be active simultaneously.

### Unified PCAP {#unified-pcap}

Write all received packets to a single continuous file:

<!-- i18n:skip -->

```bash
lc process --listen :55555 \
  --write-file /var/capture/all-traffic.pcap \
  --tls-cert server.crt --tls-key server.key
```

**Use cases**: Compliance/audit trails, forensic analysis, traffic replay.

### Per-Call PCAP (VoIP) {#per-call-pcap-voip}

Write separate SIP and RTP PCAP files for each VoIP call:

<!-- i18n:skip -->

```bash
lc process --listen :55555 \
  --per-call-pcap \
  --per-call-pcap-dir /var/capture/calls \
  --per-call-pcap-pattern "{timestamp}_{callid}.pcap" \
  --tls-cert server.crt --tls-key server.key
```

For each call, two files are created:

<!-- i18n:skip -->

```
20250123_143022_abc123_sip.pcap    # SIP signaling
20250123_143022_abc123_rtp.pcap    # RTP media
```

**Pattern placeholders**: `{callid}`, `{from}`, `{to}`, `{timestamp}`.

Files rotate independently when reaching 100MB. Per-call PCAP only applies to VoIP traffic; non-VoIP packets are handled by the other writers.

**Use cases**: VoIP call recording, per-call quality analysis, selective archival.

#### Per-call file lifecycle {#per-call-file-lifecycle}

The per-call writer manager owns the logical lifetime of every Call-ID. Its
state machine is:

| State                      | Writer admission and packet behavior                                                                                                                                                                                                                                             |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Live**                   | One manager-owned writer generation accepts SIP and RTP packets. Rotation remains part of that same generation.                                                                                                                                                                  |
| **Finalizing**             | The writer has been removed from the live set and a tombstone installed in one atomic transition. No new normal writer can be admitted while files are synced and closed, endpoint mappings are cleaned up, and completion hooks run.                                            |
| **Finalized / tombstoned** | Packets arriving for the Call-ID are expected late traffic and are suppressed. This is reported as a typed, non-fatal finalized-call result, with a warning at most once per minute and an atomic suppressed-late-packet counter; it is not reported as a file-creation failure. |
| **Expired**                | After tombstone expiry, reuse of the Call-ID may start a new writer generation. The new generation receives a collision-proof filename and never overwrites or appends to an earlier call artifact.                                                                              |
| **Manager shutdown**       | Writer admission stops, live writers transition to finalizing, and their files are flushed and closed. Use `SIGTERM` or `SIGINT` to allow this drain to complete.                                                                                                                |

Finalized Call-IDs are retained for one hour, matching the closed-call
compatibility window. The manager also applies a hard internal limit of 100,000
tombstones, evicting the oldest entries when necessary. These bounds limit
memory use while absorbing delayed or duplicated network traffic. Once either
retention bound removes an entry, a later packet can be treated as a new
Call-ID generation; artifact names still include unique generation material so
an old file cannot be mistaken for the new live call.

`per_call_pcap.max_writers` is a soft pressure threshold, not a destructive
capacity limit. Crossing it emits a rate-limited warning but does not finalize,
tombstone, or detach a possibly active call. Idle and protocol-complete calls
remain the safe reclamation paths. Operators that set this threshold must size
file-descriptor limits for temporary excursions above it.

The current policy does not retain late packets. In particular, suppressed
packets do not create a `.late` PCAP and cannot invoke the normal call-complete
hook a second time. A future late-retention mode would have to use a distinct,
standalone PCAP with its own valid header and separate completion semantics.

File modification times are not lifecycle state. A process restart or an
expired tombstone therefore never causes a writer to continue an existing file
merely because it was modified recently. Only a writer still present in the
manager's live set may append to its files. New artifacts are opened with
exclusive creation. A path collision selects a
`_gen_<Unix-nanoseconds>`-suffixed name (with a numeric retry suffix if needed),
writes a fresh standalone PCAP header, and never truncates or ambiguously
appends to the existing file.

### Auto-Rotating PCAP {#auto-rotating-pcap}

Write non-VoIP packets to auto-rotating files based on activity:

<!-- i18n:skip -->

```bash
lc process --listen :55555 \
  --auto-rotate-pcap \
  --auto-rotate-pcap-dir /var/capture/bursts \
  --auto-rotate-idle-timeout 30s \
  --auto-rotate-max-size 100M \
  --tls-cert server.crt --tls-key server.key
```

Rotation triggers:

- **Idle timeout**: close file after 30 seconds of inactivity (configurable)
- **File size**: rotate when file reaches 100MB (configurable)
- **Duration**: rotate after 1 hour maximum

Output:

<!-- i18n:skip -->

```
20250123_143022.pcap    # First burst
20250123_144530.pcap    # Next burst after 30s idle
```

**Use cases**: Network traffic bursts, session-based capture, bandwidth monitoring.

### Combining Modes {#combining-modes}

All three modes are independent. Enable them together for comprehensive capture:

<!-- i18n:skip -->

```bash
lc process --listen :55555 \
  --write-file /var/capture/all.pcap \
  --per-call-pcap --per-call-pcap-dir /var/capture/calls \
  --auto-rotate-pcap --auto-rotate-pcap-dir /var/capture/bursts \
  --tls-cert server.crt --tls-key server.key
```

VoIP packets are routed to the per-call writer. Non-VoIP packets go to the auto-rotate writer. All packets go to the unified writer.

## Command Hooks {#command-hooks}

Execute custom commands when PCAP files are written or VoIP calls complete.

### PCAP Completion Hook {#pcap-completion-hook}

Runs when any PCAP file is closed:

To compress PCAP files:

<!-- i18n:skip -->

```bash
lc process --listen :55555 --per-call-pcap \
  --pcap-command 'gzip %pcap%' \
  --tls-cert server.crt --tls-key server.key
```

To upload PCAP files to cloud storage:

<!-- i18n:skip -->

```bash
lc process --listen :55555 --per-call-pcap \
  --pcap-command 'aws s3 cp %pcap% s3://captures/' \
  --tls-cert server.crt --tls-key server.key
```

**Placeholder**: `%pcap%` — full path to the PCAP file.

### VoIP Call Completion Hook {#voip-call-completion-hook}

Runs when a VoIP call ends (after a 5-second grace period for late packets):

<!-- i18n:skip -->

```bash
lc process --listen :55555 --per-call-pcap \
  --voip-command '/opt/scripts/process-call.sh %callid% %dirname%' \
  --tls-cert server.crt --tls-key server.key
```

**Placeholders**:

| Placeholder  | Description                                |
| ------------ | ------------------------------------------ |
| `%callid%`   | SIP Call-ID                                |
| `%dirname%`  | Directory containing the call's PCAP files |
| `%caller%`   | Caller (SIP From user)                     |
| `%called%`   | Called party (SIP To user)                 |
| `%calldate%` | Call start time (RFC3339 format)           |

### DNS Tunneling Hook {#dns-tunneling-hook}

Runs when DNS tunneling is detected (processor or `tap dns` mode):

<!-- i18n:skip -->

```bash
lc process --listen :55555 \
  --tunneling-command 'echo "ALERT: %domain% score=%score%" >> /var/log/tunneling.log' \
  --tunneling-threshold 0.7 \
  --tunneling-debounce 5m \
  --tls-cert server.crt --tls-key server.key
```

**Placeholders**: `%domain%`, `%score%`, `%entropy%`, `%queries%`, `%srcips%`, `%hunter%`, `%timestamp%`.

### Hook Execution Details {#hook-execution-details}

- Commands execute asynchronously — they never block packet processing
- Commands run via shell (`sh -c`)
- `--command-timeout` controls execution timeout (default: 30s)
- `--command-concurrency` limits parallel executions (default: 10)
- Failed commands are logged but don't affect processing

## Filter Management {#filter-management}

Processors manage filters that control which packets hunters forward. This is especially important for VoIP hunters, where filters determine which calls are captured.

### Filter File {#filter-file}

Filters are stored in a YAML file:

<!-- i18n:skip -->

```bash
lc process --listen :55555 \
  --filter-file /etc/lippycat/filters.yaml \
  --tls-cert server.crt --tls-key server.key
```

Default location: `~/.config/lippycat/filters.yaml`.

**Filter file format**:

<!-- i18n:skip -->

```yaml
filters:
  - id: "filter-001"
    type: "sip_user"
    pattern: "alicent@example.com"
    action: "forward"
    enabled: true

  - id: "filter-002"
    type: "phone_number"
    pattern: "*456789"
    action: "forward"
    enabled: true

  - id: "filter-003"
    type: "ip_address"
    pattern: "192.168.1.0/24"
    action: "forward"
    enabled: false

  - id: "filter-004"
    type: "dns_domain"
    pattern: "*.malware-domain.com"
    action: "forward"
    enabled: true

  - id: "filter-005"
    type: "tls_sni"
    pattern: "*.example.com"
    action: "forward"
    enabled: true
```

### Filter Types {#filter-types}

Filters cover all supported protocol categories:

| Category      | Common Types                                                           | Example Pattern        |
| ------------- | ---------------------------------------------------------------------- | ---------------------- |
| **VoIP**      | `sip_user`, `phone_number`, `call_id`, `imsi`, `imei`                  | `alicent@example.com`  |
| **DNS**       | `dns_domain`                                                           | `*.malware-domain.com` |
| **TLS**       | `tls_sni`, `tls_ja3`, `tls_ja4`                                        | `*.example.com`        |
| **HTTP**      | `http_host`, `http_url`                                                | `api.example.com`      |
| **Email**     | `email_address`, `email_subject`                                       | `*@example.com`        |
| **RADIUS**    | `radius_username`, `radius_mac`, `radius_attribute`, `radius_compound` | `alice@example.test`   |
| **Universal** | `ip_address`, `bpf`                                                    | `10.0.1.0/24`          |

For the complete list of filter types, wildcard patterns, and matching details, see [Appendix E: Filter Type Reference](../appendices/filter-reference.md).

### Filter Distribution {#filter-distribution}

When filters are loaded, the processor automatically distributes them to all connected hunters. Hunters receive filter updates via gRPC streaming and apply them to their local packet processing.

For live changes, use the administration commands:

<!-- i18n:skip -->

```bash
lc set filter -P processor:55555 --tls-ca ca.crt \
  --type sip_user --pattern alicent
```

<!-- i18n:skip -->

```bash
lc rm filter -P processor:55555 --tls-ca ca.crt --id filter-001
```

The YAML filter file remains useful for startup state and batch import, but routine filter updates do not require a processor restart.

## Advanced Topologies {#advanced-topologies}

### Hierarchical Mode {#hierarchical-mode}

Processors can forward traffic to upstream processors, creating multi-tier architectures:

Edge processor, which receives from hunters and forwards to regional:

<!-- i18n:skip -->

```bash
lc process --listen :55555 \
  --processor regional-processor:55555 \
  --tls-cert server.crt --tls-key server.key --tls-ca ca.crt
```

Regional processor, which receives from edge and forwards to central:

<!-- i18n:skip -->

```bash
lc process --listen :55555 \
  --processor central-processor:55555 \
  --tls-cert server.crt --tls-key server.key --tls-ca ca.crt
```

Central processor for final aggregation:

<!-- i18n:skip -->

```bash
lc process --listen :55555 \
  --write-file /var/capture/all-traffic.pcap \
  --tls-cert server.crt --tls-key server.key
```

<!-- i18n:skip -->

<figure id="fig-processor-hierarchy">

<!-- i18n:skip -->

```mermaid
flowchart LR
    subgraph Site1["Site A"]
        H1[Hunter] --> E1[Edge Processor]
        H2[Hunter] --> E1
    end
    subgraph Site2["Site B"]
        H3[Hunter] --> E2[Edge Processor]
        H4[Hunter] --> E2
    end
    E1 -->|gRPC/TLS| R[Regional]
    E2 -->|gRPC/TLS| R
    R -->|gRPC/TLS| C[Central]
```

<figcaption>Forwarding through edge, regional, and central processors.</figcaption>

<!-- i18n:skip -->

</figure>

Each processor in the chain shown in {{#figure fig-processor-hierarchy}} can write PCAP locally in addition to forwarding upstream.

Packet forwarding is the compatibility default. To relay normalized events
with a recoverable per-hop admission boundary, configure each non-terminal
processor explicitly:

<!-- i18n:skip -->

```bash
lc process --listen :55555 --id regional \
  --processor central:55555 --forward-mode events \
  --event-delivery-profile reliable \
  --event-destination-id central-events --event-trusted-cert central.crt \
  --event-spool-dir /var/lib/lippycat/processor-event-spool \
  --tls-cert server.crt --tls-key server.key --tls-ca ca.crt
```

The relay preserves the originating producer identity and sequence. Reliable mode retains unacknowledged batches in the event spool; memory-only mode can lose acknowledged work on a crash. Bound event modes reject packet fallback. Only unbound `memory-only` compatibility mode may explicitly enable `--event-fallback-to-packets`.

Configure the authenticated immediate receiver before enabling reliable events. See [Event receiver binding](../part4-administration/operations.md#event-receiver-binding) for mTLS, custody scope, immutable storage identity and migration, and the [configuration reference](../appendices/config-reference.md#event-receiver-binding-settings) for flags, YAML and environment variables.

### Operating the reliable upstream event spool {#operating-the-reliable-upstream-event-spool}

Give each processor its own spool directory and monitor both its configured
limit and filesystem free space. Encoded record payloads are limited to 4 MiB
even when total spool storage is unlimited. The receiver's
`--event-ingress-max-batch-bytes` must therefore be at least 4 MiB, and
`--event-queue-size` must accommodate a complete incoming batch (up to 4,096
events). For recovery behavior and the safe response to startup or durability
errors, see
[Event spool storage and recovery](../part4-administration/operations.md#event-spool-storage-and-recovery).

### Virtual Interface {#virtual-interface}

Expose aggregated traffic from all connected hunters on a virtual network interface, enabling integration with third-party tools:

Start a processor with a virtual interface:

<!-- i18n:skip -->

```bash
lc process --listen :55555 --virtual-interface \
  --tls-cert server.crt --tls-key server.key
```

Monitor the interface with Wireshark:

<!-- i18n:skip -->

```bash
wireshark -i lc0
```

Alternatively, run an IDS on the aggregated stream:

<!-- i18n:skip -->

```bash
snort -i lc0 -c /etc/snort/snort.conf
```

Virtual interface flags: `--virtual-interface`, `--vif-name` (default: `lc0`), `--vif-type` (tap/tun), `--vif-buffer-size`.

Requires `CAP_NET_ADMIN` capability.

## Configuration File {#configuration-file}

All processor flags can be set in `~/.config/lippycat/config.yaml`:

<!-- i18n:skip -->

```yaml
processor:
  listen_addr: "0.0.0.0:55555"
  id: "prod-processor-01"
  max_hunters: 100
  max_subscribers: 100
  write_file: "/var/capture/packets.pcap"
  enable_detection: true
  filter_file: "/etc/lippycat/filters.yaml"

  per_call_pcap:
    enabled: true
    output_dir: "/var/capture/calls"
    file_pattern: "{timestamp}_{callid}.pcap"

  auto_rotate_pcap:
    enabled: true
    output_dir: "/var/capture/bursts"
    idle_timeout: "30s"
    max_size: "100M"

  pcap_command: "gzip %pcap%"
  voip_command: "/opt/scripts/process-call.sh %callid% %dirname%"
  command_timeout: "30s"
  command_concurrency: 10

  tls:
    cert_file: "/etc/lippycat/certs/server.crt"
    key_file: "/etc/lippycat/certs/server.key"
    ca_file: "/etc/lippycat/certs/ca.crt"
    client_auth: true
```

For production deployment procedures (systemd services, monitoring, health checks), see [Chapter 12: Operations Runbook](../part4-administration/operations.md).

### Upstream Failover {#upstream-failover}

Use `--processors upstream-a:55555,upstream-b:55555` for ordered external alternatives with one sticky active connection. See [Failover and Reliable Delivery](processor-failover.md#failover-and-reliable-delivery) for shared selection settings, authenticated raw relay admission, signed policy, central receipts and operational limits. Tap local outputs continue during upstream outages; independent receivers keep separate analysis state.
