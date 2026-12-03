# CLI Administration {#cli-administration}

lippycat provides a set of CLI commands for managing and inspecting distributed deployments, shown in {{#figure fig-admin-command-resources}}. These commands follow a consistent verb-object pattern and output JSON for easy scripting.

<!-- i18n:skip -->

<figure id="fig-admin-command-resources">

<!-- i18n:skip -->

```mermaid
flowchart LR
    subgraph Commands["CLI Admin Commands"]
        direction TB
        Show["lc show"]
        List["lc list"]
        Set["lc set"]
        Rm["lc rm"]
    end

    subgraph Targets["Resources"]
        direction TB
        Proc[Processor Status]
        Hunters[Hunter Info]
        Filters[Filters]
        Topo[Topology]
        Ifaces[Interfaces]
    end

    Show --> Proc
    Show --> Hunters
    Show --> Topo
    Show --> Filters
    List --> Ifaces
    List --> Hunters
    List --> Filters
    Set --> Filters
    Rm --> Filters
```

<figcaption>Administration commands and the resources they manage.</figcaption>

<!-- i18n:skip -->

</figure>

All remote commands connect to a processor via gRPC and share a common set of connection flags. Local commands (`show config`, `list interfaces`, `rm packet-spool`, `rm event-spool`) run without a processor connection.

The example results below use illustrative values. Interface names and descriptions depend on the host; optional JSON fields depend on the deployment and available telemetry.

## Offline Spool Purge {#offline-spool-purge}

Stop the hunter, processor or tap and wait for all workers to finish before using `lc rm packet-spool` or `lc rm event-spool`. These commands take exclusive ownership of existing sender storage. Busy, missing, uninitialized, unbound or incompatible stores are refused; purge does not initialize or migrate them. Supply the original source, logical destination and storage configuration. Endpoint edits do not authorize discarding old custody.

Purge commits a fresh `operator_block` generation and exact loss coverage before deleting retained payload. It preserves directories, producer identities, sequence and ACK frontiers, existing losses and confirmations, and encryption keys. Even an empty purge fences earlier enable attempts. It never acknowledges delivery or enables a destination. Removing payload files does not promise secure erasure; metadata and exact loss reports remain for normal receipt settlement.

Use the original configured raw storage limits, especially if they exceed the command defaults. Age expiry is disabled during administrative open so deliberate removal is recorded as `purged`, not `expired`. Insufficient loss metadata capacity preserves the retained payload. See the [raw purge flags](../appendices/command-reference.md#lc-rm-packet-spool) and [event purge flags](../appendices/command-reference.md#lc-rm-event-spool).

Raw packet purge, with the original receipt scope and protection mode:

<!-- i18n:skip -->

```bash
lc rm packet-spool --dir /var/lib/lippycat/raw \
  --source-id edge-01 --destination-id central-domain \
  --ack-scope central --protection private
```

For encrypted raw storage, also provide its active `--key-id` and `--key-file`, and any required prior `--read-key id=path` references. A hunter's bound event spool uses its original source ID and the single PEM certificate matching the stored authority pin:

<!-- i18n:skip -->

```bash
lc rm event-spool --dir /var/lib/lippycat/events \
  --source-id edge-01 --destination-id central-domain \
  --trusted-cert /etc/lippycat/central.crt
```

Processor/tap upstream storage requires the complete initialized root and `--upstream-root`; `--source-id` and direct child purge are refused in this mode. The command acquires the root and every child before blocking the shared destination. Child purges are separate transactions: a partial failure leaves the root blocked for inspection and retry, with the root, guard and child directories retained.

<!-- i18n:skip -->

```bash
lc rm event-spool --upstream-root --dir /var/lib/lippycat/upstream-events \
  --destination-id central-domain --trusted-cert /etc/lippycat/central.crt
```

A failed publication retains payload under the last known custody metadata; uncertain durability deletes nothing and requires reopening the same store to resolve its visible complete state. A committed purge may report a later cleanup failure: the block and loss coverage are already durable, and cleanup can be retried. Preserve the directory and follow the reported error rather than deleting files.

After restart with the original binding, normal receiver authentication, valid receipts and pending loss delivery remain available while blocked. Resuming payload production or delivery requires a separate explicit authenticated same-destination enable. See [raw packet destination access](../part3-distributed/hunt.md#raw-packet-destination-access) and [upstream event protection](../part3-distributed/processor-failover.md#protect-upstream-event-spools).

## Connection Flags {#connection-flags}

Every remote command supports these flags. **TLS is enabled by default** — you must explicitly pass `--insecure` to disable it.

| Flag                | Description                                                      |
| ------------------- | ---------------------------------------------------------------- |
| `-P, --processor`   | Processor address (host:port) — **required** for remote commands |
| `--tls-ca`          | CA certificate file                                              |
| `--tls-cert`        | Client certificate (for mTLS)                                    |
| `--tls-key`         | Client private key (for mTLS)                                    |
| `--tls-skip-verify` | Skip certificate verification (testing only)                     |
| `--insecure`        | Disable TLS entirely (testing only)                              |

These flags can also be set in the config file under `remote`:

<!-- i18n:skip -->

```yaml
remote:
  processor: "processor.example.com:55555"
  insecure: false
  tls:
    ca: "/etc/lippycat/certs/ca.crt"
    cert: "/etc/lippycat/certs/client.crt"
    key: "/etc/lippycat/certs/client.key"
    skip_verify: false
```

## Inspecting with `lc show` {#inspecting-with-lc-show}

The `show` command retrieves information from a running processor. All subcommands except `show config` require `-P`.

### `show status` {#show-status}

Display processor health and aggregate statistics:

<!-- i18n:skip -->

```bash
lc show status -P processor:55555 --tls-ca ca.crt
```

<!-- i18n:skip -->

```json
{
  "storage": {
    "filters": {
      "mode": "yaml",
      "state": "ready",
      "last_outcome": "committed",
      "commits": 3
    }
  },
  "processor_id": "central-proc",
  "status": "healthy",
  "total_hunters": 1,
  "healthy_hunters": 1,
  "warning_hunters": 0,
  "error_hunters": 0,
  "total_packets_received": 12500,
  "total_packets_forwarded": 0,
  "total_filters": 3
}
```

On a processor that owns a reliable raw-packet custody store, `lc show status` includes `raw_packets.receiver`. Compare counters only for the same processor and `counter_epoch`. Opening the store starts a new epoch. Version 1 reports measured zeros explicitly. Older peers and processors without a terminal store omit the block.

`committed_packet_products` counts products at their first durable commit within the receiver epoch. The count advances before the processing checkpoint and still includes the commit if its receipt is lost. After a restart, the new epoch starts at zero while recovered records can still contribute to processing checkpoints. `committed_saturated` marks the count as a lower bound. Older receivers omit these two fields.

`checkpointed_packet_products` counts packet products after the receiver records successful processing, including recovered work. `duplicate_packet_products` counts the packet products in each already committed batch received again. `late_packet_observations` counts observations that precede the watermark for their source, session and capture epoch. A retry can count an observation again. Each counter has its own overflow marker (`checkpointed_saturated`, `duplicates_saturated` or `late_saturated`). Once true, the corresponding value is a lower bound for that epoch. Hunter sender attempts and acknowledgments remain under `stats.raw_packets.delivery` in `lc show hunter`.

### `show hunter` {#show-hunter}

Display details for a specific hunter:

<!-- i18n:skip -->

```bash
lc show hunter --id edge-01 -P processor:55555 --tls-ca ca.crt
```

<!-- i18n:skip -->

```json
{
  "hunter_id": "edge-01",
  "hostname": "capture-node-1",
  "remote_addr": "10.0.1.10:45678",
  "status": "healthy",
  "connected_duration_sec": 3600,
  "interfaces": ["eth0"],
  "source_stats_reported": true,
  "stats": {
    "packets_captured": 500000,
    "packets_matched": 12500,
    "packets_forwarded": 12500,
    "packets_dropped": 0,
    "capture_losses": 0,
    "analysis_losses": 0,
    "queue_losses": 0,
    "unsupported_kind_losses": 0,
    "transport_losses": 0,
    "capture_buffer_regular_drops": 0,
    "capture_buffer_sip_drops": 0,
    "capture_buffer_sip_demotions": 0,
    "batch_channel_drops": 0,
    "batch_queue_refused_packet_products": 0,
    "retirement_discards": 0,
    "capture_queue_retired_packet_products": 0,
    "capture_buffer_regular_len": 0,
    "capture_buffer_regular_capacity": 1000,
    "capture_buffer_sip_len": 0,
    "capture_buffer_sip_capacity": 100,
    "capture_buffer_output_len": 0,
    "capture_buffer_output_capacity": 100,
    "buffer_bytes": 1048576,
    "active_filters": 3,
    "cpu_percent": 12.5,
    "memory_rss_bytes": 67108864,
    "rtp_ownership_unresolved": 0,
    "rtp_ownership_ambiguous": 0,
    "identity_inheritance_suppressed": 0,
    "tcp_established_idle_retentions": 0,
    "tcp_pre_rearm_discarded_chunks": 0,
    "tcp_rearm_rejected_chunks": 0
  },
  "capabilities": {
    "filter_types": ["sip_user", "ip_address"],
    "max_buffer_size": 67108864,
    "gpu_acceleration": true,
    "af_xdp": false
  }
}
```

`show hunter`, `show topology`, and `list hunters` expose `capture_losses`, `analysis_losses`, `queue_losses`, `unsupported_kind_losses`, and `transport_losses` inside each available hunter `stats` object, including zero counters. The sibling `source_stats_reported` is `true` after a source stats report and `false` when the source has not reported; `stats` may still contain processor-owned values. An omitted flag means source availability is unknown with an older peer; a missing stats object appears as `stats: null`. Availability does not prove freshness or capture generation. These stage counts can overlap and use different units; analysis counts reported analysis opportunities or refusals. Do not sum them as packet loss or derive percentages or health from them.

For a native tap, `capture_losses` combines drops in the regular and SIP capture lanes with upstream event capture losses. Output discarded at shutdown has its own `shutdown_discarded_packet_products` count.

The legacy `packets_dropped` count includes reported outcomes from several paths; dividing it by `packets_captured` yields a reported-drop pressure heuristic, not deduplicated original-packet loss. A missing or zero captured-record denominator supplies no percentage. Named stage counters retain their separate units and must not be added to this numerator. `buffer_usage` describes occupied queue slots rather than owned bytes.

`batch_channel_drops` is a legacy mixed processing/delivery aggregate. The optional `batch_queue_refused_packet_products` isolates packet-product envelopes refused at final bounded best-effort batch queue admission, including failed overflow encoding or writes. It excludes successful disk spill, policy rejection, pre-queue preparation failure, stream-send failure and retirement. The counter is cumulative for the source statistics lifetime and is a subset of `batch_channel_drops`, already included in `packets_dropped`; never add it again or treat envelopes as unique original packets.

After a hunter opens its best-effort disk overflow writer, `best_effort_disk_capacity_refused_packet_products` counts packet products discarded because the batch would exceed the configured overflow byte limit. `best_effort_disk_write_failed_packet_products` counts products discarded when creating, writing or closing an overflow file fails. Both counts are included in `batch_queue_refused_packet_products` and the legacy drop totals. A successful spill or an encoding refusal increments neither count. Heartbeats and sealed batches carry separate snapshots from the same source epoch.

An absent `batch_queue_refused_packet_products` from an older peer is unavailable; a present `0` is a measured zero. The counter saturates at `18446744073709551615` (`MaxUint64`), which is a lower bound once reached. Heartbeat and packet-batch values are alternative snapshots of the same counter, not additive observations.

The optional `send_error_packet_products` counts packet products passed to an actual whole-message best-effort RPC `Send` that returned an error, including cancellation after the call began. The remote outcome can be uncertain: these are not unique lost packets, confirmed remote rejections or custody acknowledgements. Missing streams, local conversion failures, unsupported peer link/view formats, selection rejection, queue refusal and retirement before send are excluded. Reliable forwarding does not record this stage; native tap handoff has no such RPC and reports it as unavailable. This counter is a subset of `batch_channel_drops`, already included in `packets_dropped`; never add it again.

Send-error counts share the source run’s `counter_epoch` and `counters_saturated` marker across route replacement. Exact `MaxUint64` remains exact until positive overflow; the sticky marker can also reflect another counter in that source group. An absent field means unavailable; present `0` is measured zero. Published batches retain their original statistics: a later failed send appears in subsequent source snapshots, without rewriting that batch. Heartbeat and received-batch reports are alternative cumulative observations, not additive counts or proof that source statistics are current.

The optional `observed_capture_boundary_refused_attempts` counts calls refused by the observed-capture callback’s lifetime or policy gate before the callback runs. Its unit is a refused attempt: a completed SIP callback can represent several retained segments, and SMS validity probes can repeat. Do not infer packet-product counts or unique packet loss. Initialization refusal and an admitted callback returning false are excluded, as are refusals at other selection, queue, send or retirement boundaries. It is a nonadditive subset of the legacy mixed `batch_channel_drops` and `packets_dropped` totals; never add it again.

Observed-capture refusal attempts share the source `counter_epoch` and sticky `counters_saturated` marker, including across forwarding-manager replacement. Exact `MaxUint64` is still exact until positive overflow; another source counter can set the shared marker. Missing means unavailable, including native tap handoff and older collectors; present `0` is measured zero. Sealed batches retain their original snapshot, while subsequent source snapshots expose later refusals. Heartbeat and received-batch observations retain separate availability and must not be summed or used to infer source freshness, custody or health.

`prequeue_boundary_refused_packet_products` counts concrete envelopes refused by initial forwarding validation before queue ownership. A published policy fault also counts at this boundary while the hunter producer still owns admission. It uses the source counter epoch and saturation marker. Hunters include these refusals in `packets_dropped`. Native protocol taps with a retained packet publisher report initial selection refusals independently of their legacy drop totals. A source that measures this stage can report zero. Pre-callback attempts and later queued validation have separate fields.

The optional `native_analysis_lost_original_records` counts original records reported lost by native DNS, HTTP, TLS and email tap processing. A reporting source can publish a measured zero. A missing value means the source does not report this field. Control events with no associated originals contribute zero. This field shares the source counter epoch and saturation marker and breaks down part of the legacy drop total. Processor status and received-batch views show their own snapshots.

The optional `dns_analysis_lost_original_records` counts unpublished originals lost during native DNS analysis in `hunt dns` packet mode. A source with this measurement can report zero, and sources without it omit the field. The counter uses the source counter epoch and saturation marker. Processor status and received-batch views show their own snapshots. Older hunters can include these losses in `queue_losses`. Compare event queue loss between sources that have upgraded.

The optional `packet_analysis_lost_original_records` counts unpublished originals lost during native HTTP, email and TLS analysis in hunter packet mode. Reporting sources can publish zero. Other profiles and older sources omit the field. The count shares the source epoch and saturation marker. Processor status, Nodes and Statistics show the latest source report. Received-batch views keep the saved source snapshot. Older hunters can include these originals in `queue_losses`. On upgraded hunters, `queue_losses` reports event dispatcher and sink losses.

The optional `forwarding_metadata_encoding_error_packet_products` counts packet products that stop at typed metadata encoding before source handoff. Capacity and admission have their own fields. Each sealed batch or heartbeat samples the source counter epoch and saturation marker. A present zero is a measurement.

The optional `native_original_conversion_failed_attempts` counts failed attempts by a tap source to build a packet representation backed by the captured original. One attempt can refer to several records, so use this field as a stage diagnostic in the source counter epoch. The tap status and sealed batches can report a measured zero. Sources without this measurement omit the field.

The optional `native_sip_metadata_retention_refused_packet_products` counts concrete native tap packet products that stop when the SIP retention owner refuses space for publication metadata. It includes captured, injected and policy-selected packets. A reporting source can publish zero. Tap status and sealed batches keep their respective observations in the source counter epoch with sticky saturation. The legacy drop total has its existing definition.

The optional `capture_queue_destination_refused_packet_products` and `capture_queue_shutdown_refused_packet_products` count dequeued products rejected before selection by a reliable destination or by shutdown, respectively. Both are subsets of `capture_queue_retired_packet_products` and share the source counter epoch and saturation marker. A reporting gate can publish zero. Older sources and sources without the corresponding gate omit the field. Processor status and received-batch views keep separate snapshots.

The optional `queued_boundary_refused_packet_products` counts already-queued selected envelopes terminally refused by captured authority, provenance, association or artifact validation, excluding ordinary selection revalidation. It does not identify why an opaque check refused: expiry, generation replacement and revocation cannot be inferred from this count. Initial admission, preparation or resource failure, batch queue refusal, failed RPC send, retirement and observed-capture callback attempts are separate populations. This source-lifetime stage is a nonadditive subset of `batch_channel_drops`, already included in `packets_dropped`; never add it again or interpret envelopes as unique lost original packets.

Queued-boundary refusals share the source `counter_epoch` and sticky `counters_saturated` marker across forwarding-manager replacement. Hunter and native tap report a measured zero; absent fields from older peers remain unavailable. Exact `MaxUint64` remains exact until positive overflow, and the shared marker may reflect another source counter. Sealed batches keep their original snapshot. Current heartbeat and historical received-batch reports retain separate availability and must not be summed or used to infer freshness, custody, health or flow control.

The optional `capture_queue_retired_packet_products` reports capture-queue products retired before selection, separately from selected forwarding `retirement_discards`. A present `0` is measured; an absent legacy field is unavailable. It is not part of legacy drop aggregates. See [capture totals](operations.md#capture-totals) for ownership boundaries and counter lifetime.

`retirement_discards` counts selected packet-product envelopes abandoned by a retiring local owner before downstream handoff, including pending producer batches, dequeued sender batches awaiting admission and admitted envelopes remaining in a best-effort route’s transient disk buffer after its producer and sender join. Shared memory queue batches remain available to a successor route. Hunter and tap report this counter separately from `batch_channel_drops`; it is already included in `packets_dropped`. An absent field from an older peer is unavailable, while an explicit `0` reports no such retirements in that snapshot. These are envelope counts, not unique lost original records.

Within `rtp_ebpf`, each scope’s `kernel_counters` qualifies its `decision_counters`, while `kernel_loss_counters` qualifies the aggregate `evidence_kernel_lost` count. Both use the successful kernel map-set lifetime, independently of controller, evidence-reader, clock and source-counter lifetimes. Reason counts overlap and are observations of socket-filter decisions, not unique lost packets. Per-CPU cells and checked reason/domain sums saturate: exact `MaxUint64` remains exact until positive overflow, and sticky markers identify lower bounds. Overflow in one decision reason does not imply overflow of the independent evidence-loss total.

Kernel metadata version `1` with a nonempty epoch qualifies measured zero and false saturation. Missing metadata, an empty epoch, an unsupported version or failed counter reads remain unavailable. Partial or inconsistent domain reads do not qualify an aggregate. Status polling never consumes evidence-loss change tracking. Maintenance separately compares raw per-CPU loss cells before settling correlation, so a capped total cannot hide later losses. Any overflowing raw loss cell keeps pending correlation incomplete on every maintenance pass until the backend is replaced; aggregate sum overflow alone still permits raw-cell change detection. These diagnostics do not change admission decisions, control generations, custody or flow control.

Kernel counter updates use atomic operations when the kernel supports them. If bounded update retries cannot preserve an exact count, the affected domain’s measurements become unavailable until backend replacement; this uncertainty is distinct from numeric overflow. Maintenance treats unavailable loss measurements as a continuity gap and keeps pending correlation incomplete. This diagnostic failure does not grant packet authorization or alter the configured admission policy.

### `show topology` {#show-topology}

Display the complete distributed topology tree. Useful for verifying hierarchical deployments:

<!-- i18n:skip -->

```bash
lc show topology -P processor:55555 --tls-ca ca.crt
```

<!-- i18n:skip -->

```json
{
  "processor_id": "central-proc",
  "address": ":55555",
  "status": "healthy",
  "hierarchy_depth": 0,
  "reachable": true,
  "hunters": [
    {
      "hunter_id": "edge-01",
      "hostname": "capture-node-1",
      "remote_addr": "10.0.1.10:45678",
      "status": "healthy",
      "connected_duration_sec": 3600,
      "interfaces": ["eth0"],
      "source_stats_reported": true,
      "stats": {
        "packets_captured": 500000,
        "packets_matched": 12500,
        "packets_forwarded": 12500,
        "packets_dropped": 0,
        "capture_losses": 0,
        "analysis_losses": 0,
        "queue_losses": 0,
        "unsupported_kind_losses": 0,
        "transport_losses": 0,
        "capture_buffer_regular_drops": 0,
        "capture_buffer_sip_drops": 0,
        "capture_buffer_sip_demotions": 0,
        "batch_channel_drops": 0,
        "retirement_discards": 0,
        "capture_buffer_regular_len": 0,
        "capture_buffer_regular_capacity": 1000,
        "capture_buffer_sip_len": 0,
        "capture_buffer_sip_capacity": 100,
        "capture_buffer_output_len": 0,
        "capture_buffer_output_capacity": 100,
        "buffer_bytes": 1048576,
        "active_filters": 3,
        "cpu_percent": 12.5,
        "memory_rss_bytes": 67108864,
        "rtp_ownership_unresolved": 0,
        "rtp_ownership_ambiguous": 0,
        "identity_inheritance_suppressed": 0,
        "tcp_established_idle_retentions": 0,
        "tcp_pre_rearm_discarded_chunks": 0,
        "tcp_rearm_rejected_chunks": 0
      },
      "capabilities": {
        "filter_types": ["sip_user", "ip_address"],
        "max_buffer_size": 67108864,
        "gpu_acceleration": true,
        "af_xdp": false
      }
    }
  ],
  "downstream_processors": [
    {
      "processor_id": "region-east",
      "address": "10.0.2.1:55555",
      "status": "healthy",
      "upstream_processor": "central-proc:55555",
      "hierarchy_depth": 1,
      "reachable": true
    }
  ]
}
```

### `show filter` {#show-filter}

Display details for a specific filter:

<!-- i18n:skip -->

```bash
lc show filter --id myfilter -P processor:55555 --tls-ca ca.crt
```

### `show config` {#show-config}

`show config` prints a local JSON settings map with inline credentials replaced by `[REDACTED]`. API-key records and credential subtrees are redacted before serialization; key file paths and public key IDs remain visible. The live configuration is not changed.

<!-- i18n:skip -->

```bash
lc show config
```

The version 1 report from `show config --effective --source live` includes requested and effective values, units, source, scope and applicability. Use `--source offline` to inspect `hunter.offline.repeat_count` (total passes, default `1`) and `hunter.offline.pace` (timestamp pacing, default `false`). Both show a null effective value for live capture. Disabled disk capacity is inactive, and live capture settings are inapplicable offline.

The batch queue row gives the resolved capacity in batches. Hunter construction creates that channel before inspecting replay files or opening the packet spool. If the Go runtime rejects the channel size, startup returns an error naming `hunter.batch_queue_size`.

The report shows three independent detector limits for live and offline capture. `detector.max_flows` counts flows, `detector.max_cache_entries` counts cached results, and `detector.max_sip_ip_pairs` counts SIP endpoint pairs.

For hunters that process SIP, `voip.sip_retained_payload_bytes` and `voip.sip_retained_metadata_bytes` show the separate byte limits shared across the producer’s SIP buffers. The report shows the configured limits for both live capture and file replay.

Run `lc show config --effective --protocol voip` with `--source live` or `--source offline` to inspect `voip.call_expiration_time`. The report shows the duration, its effective value in nanoseconds and its source. A source of `default` means the active VoIP profile supplied the duration.

Add `--protocol voip` to `show config --effective` to include the buffered TCP SIP settings. `voip.max_streams` counts active connections in packet capture and TCP-capable event capture, live or from files. Both directions share a slot and zero means unlimited. `voip.tcp_sip_idle_timeout` reports the live reader timeout in nanoseconds. A zero request selects the 120-second default. File replay uses its capture clock, so the live timeout is inapplicable. UDP-only event forwarding leaves the stream limit and live timeout inactive.

Use `--protocol voip` to resolve the three VoIP original-preservation settings. Other protocol contexts retain the requested value and source, with status `unsupported` and a null effective value.

The common and VoIP reports show `hunter.voip_filter.enabled`, `hunter.voip_filter.gpu_backend` and `hunter.voip_filter.gpu_batch_size` with their sources. Dedicated VoIP always enables its matcher. The backend preference and batch size are inactive when filtering is disabled or startup supplies no accelerator settings. An explicit batch size of zero stays zero. The local report uses its own build’s defaults. Backend availability is `unavailable`. Other protocol contexts reject explicit GPU settings.

Add `--protocol email` to report the selected mail protocols, plaintext server ports and body preview settings for `hunt email`. The report shows a null effective value for ports outside the selected protocol. Body preview settings apply to SMTP and POP3, and the per-message byte limit becomes effective when body capture is enabled. Message selectors stay outside the report.

Add `--protocol dns` to report typed DNS server ports, UDP-only capture, the retained byte limit and the TCP session limit. The TCP session limit is inactive during UDP-only capture. Add `--protocol tls` to report the selected TLS server ports. Both contexts use the startup validation for the selected forwarding mode.

For `--protocol tls` in packet mode, `events.reassembly.max_retained_bytes` has scope `hunter_tls_packet_retention`. The native TLS packet owner uses this allowance for retained originals, reassembly and selection evidence.

Add `--protocol http` to report the selected HTTP server ports and session limit from the HTTP hunter startup settings.

Add `--protocol radius` to report the selected UDP capture ports and ordinary transaction association limits. Effective capture ports include 1812 and 1813. The timeout, quiet guard, cleanup interval and candidate limits apply to both packet and event forwarding in a dedicated RADIUS hunter.

For live capture and file replay, `hunter.forward_mode` selects `packets` (the default) or `events` before processor negotiation. In packet mode, `hunter.packets.delivery_profile` selects `best_effort` (the default) or `reliable`. In event mode, `hunter.events.delivery_profile` selects `reliable` (the default) or `memory_only`. The report preserves the requested spelling. For example, a request for `MEMORY-ONLY` appears as `memory_only` when active. The unused profile shows `inactive`, its requested value and source, and a null effective value.

Both forwarding modes use `hunter.failover.attempt_timeout` to limit each processor connection attempt. The default request of `10s` appears as `10000000000` effective nanoseconds. After a disconnect, `hunter.failover.reconnect_attempts` sets how many times to retry the active processor before choosing another candidate. The default is `1`. Set it to `0` to skip that retry. The corresponding hunter flags are `--processor-attempt-timeout` and `--processor-reconnect-attempts`.

Each failed processor candidate has its own exponential retry delay. `hunter.failover.retry_initial` sets the initial delay (default `1s`) and `hunter.failover.retry_max` sets its ceiling (default `1m`). The initial value must be positive and at most the ceiling. The report shows each duration in nanoseconds. The scheduler adds jitter when choosing the actual delay. Configure these values in YAML or override them with `LIPPYCAT_HUNTER_FAILOVER_RETRY_INITIAL` and `LIPPYCAT_HUNTER_FAILOVER_RETRY_MAX`.

The `promiscuous` row shows whether the hunter requests promiscuous mode on each live capture handle. Its effective value is null for offline input. For both sources, `hunter.no_filter_policy` shows how the hunter handles a published policy with no applicable selectors. The default `deny` selects no packets. An explicit `allow` selects packets within the other capture and forwarding restrictions.

For live capture and file replay, `esp_null` enables explicit ESP-NULL decoding. When it is enabled, `esp_heuristic` shows `inactive`. The report retains the requested heuristic value and its source. The integrity check value size, `esp_icv_size`, applies in either decoding mode. Its default `-1` selects automatic detection. Fixed sizes are `0`, `8`, `12` and `16` bytes. When both modes are disabled, the size shows `inactive` with a null effective value. An invalid size still fails validation.

`hunter.events.spool.max_bytes` limits logical pending bytes in the hunter event spool. The default is `1073741824` bytes (1 GiB). An explicit `0` removes the total byte limit. `hunter.events.spool.max_age` limits how long batches may remain in the spool. Its requested value is a Go duration string and its effective value is an integer in nanoseconds. The default is `24h0m0s` (86400000000000 ns). An explicit `0s` disables age-based expiry.

Both rows report the source of the selected value. An explicit flag has highest priority, followed by the environment variable, the selected configuration file and the default. For live and offline input, both rows are `active` when event forwarding is configured, with reliable or memory-only delivery. With packet forwarding configured, both are `inactive` and show the requested value and its source with a null effective value. The report uses the configured mode before negotiation.

`hunter.events.spool.exhaustion_policy` controls which event batches the hunter drops when a spool limit is reached. `drop_oldest` (the default) removes the oldest retained batches to make room. `drop_new` rejects the incoming batch. The report preserves the requested spelling and shows the effective policy in lowercase. An explicit empty string selects `drop_oldest`. The policy applies to live and offline event forwarding with either `reliable` or `memory_only` delivery. Packet forwarding shows a null effective policy. Set it with `--event-spool-exhaustion-policy`, `LIPPYCAT_HUNTER_EVENTS_SPOOL_EXHAUSTION_POLICY` or the configuration file, in that order of precedence.

The effective hunter report shows the requested `hunter.events.fallback_to_packets`, its configuration source and the permission the event negotiation would receive. Permission is available for live, unbound `memory_only` event forwarding in generic and RADIUS capture. Other profiles show a null effective value and reject an explicit true request. The report reads the local configuration without opening certificate files or printing destination identifiers.

For reliable packet forwarding, the six limits under `hunter.packets.spool` apply to live capture and file replay. A requested `0` for `max_bytes` or `max_age` means unlimited. The report shows age as a Go duration and the effective value in nanoseconds. For `max_record_bytes`, zero selects 4 MiB. For `max_read_bytes`, zero selects the larger of 16 MiB and the effective record limit. For `max_records` and `max_loss_ranges`, zero selects 4096 each.

Use the configuration file or a `LIPPYCAT_HUNTER_PACKETS_SPOOL_` environment variable with the setting name in uppercase, such as `LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_RECORDS`. The environment takes precedence. Best-effort packet delivery and event forwarding show these rows as inactive with null effective values. Setting a packet spool limit explicitly requires reliable packet forwarding.

The offline view includes all six `hunter.offline.max_*` reader limits. It shows the temporary storage limit as inactive because hunter file replay streams in source order. The live view marks the reader limits inapplicable. The report displays configured limits without opening or printing input paths.

`show config --effective` reports the selected `voip.pattern_algorithm` and its source. `voip.pattern_buffer_mb` is marked `unsupported` and has a null effective value. Its default request of 64 MiB is a placeholder. The hunter refuses explicit pattern-memory requests at startup.

The view also includes existing SIP scheduling and IP fragment reconstruction settings. SIP promotion capacity counts bidirectional flows; promotion idle time and fragment stale ages are shown as Go duration strings and effective nanoseconds. Cleartext SIP ports retain their requested decimal strings, while effective ports are normalized and deduplicated; they are inactive when port hints are disabled. The `ipv4_defrag` and `ipv6_defrag` ceilings cover separate family pools. All live capture domains in one activation or all files in one ordered pass share their family’s pool. Each datagram also has its own fragment cap. IPv4 sweep intervals and both families’ reconstruction limits apply to live and offline capture. The source label identifies the selected configuration layer with the same precedence as startup. These are configured limits and scheduling settings, not measurements of allocated memory, retained fragments or a running capture backend.

For `hunter.capture_payload_bytes`, `regular_input_payload_limit_bytes` shows how much of the configured pool regular input can occupy. A one-byte pool reports zero for regular input. The SIP priority lane can use the full pool. Both limits are available before capture starts.

The effective view uses the same strict common-resource resolver as hunter startup. It does not query a running hunter or open capture devices, stores or listeners. Backend measurements remain unavailable before capture starts. A `viper` source means the public configuration API cannot determine whether the selected value came from a file, a programmatic override or a registered default. Other protocol-specific analyzer budgets and other roles are outside this view.

If configuration cannot be serialized safely, the command fails without printing its values.

## Listing with `lc list` {#listing-with-lc-list}

### `list interfaces` {#list-interfaces}

Discover network interfaces available for capture. This is a local command — no processor connection needed:

<!-- i18n:skip -->

```bash
lc list interfaces
```

<!-- i18n:skip -->

```
NAME     TYPE       STATE  ADDRESSES                NOTES
eth0     Ethernet   up     192.168.1.42/24           default route
wlan0    Wi-Fi      down   —
lo       Loopback   up     127.0.0.1/8, ::1/128
any      Aggregate  —      —                        all network interfaces

7 additional capture devices hidden; use --all to show them.
```

The default view includes physical interfaces, loopback, VPN/tunnel interfaces, and unclassified network interfaces, even when down. `any` appears only when provided by the capture library. Recognized bridges, selected virtual links such as container veth and VM TAP devices, and special capture sources such as D-Bus and NFQUEUE are hidden; interfaces with a detected default route remain visible. Use `--all` to see every capture device. Long address lists wrap onto continuation lines without omitting addresses.

On Linux, OS metadata supplies interface types, operational state, and IPv4/IPv6 default-route hints from the main routing table. Other platforms use available metadata with unknown fallbacks. The default-route hint does not evaluate policy routing or select the right interface for your capture automatically.

<!-- i18n:skip -->

```bash
lc list interfaces --all
lc list interfaces --names
lc list interfaces --json --check
```

`--names` prints one name per line and cannot be combined with `--json` or `--check`. JSON contains an `interfaces` array, a `hidden_count`, and optional `warnings`. Each interface includes `name`, `type`, `state`, and `default_route`; `description` and `addresses` are included when available. Address entries contain `ip` and an optional `prefix_len`.

Listing does not test permissions or require root. `--check` briefly opens displayed network devices without promiscuous mode and closes them without reading packets. Its `CAPTURE` column reports `available`, `unavailable`, or `skipped`; failures appear in `NOTES`. Special capture sources are skipped. With `--json`, results use `capture_access` and optional `capture_error` fields. These results describe access at the time of the check; later captures may use different options.

Per-device access failures do not fail the command. Enumeration failures return a nonzero exit status and write diagnostics to stderr (`--json` uses a JSON error object). Discovery warnings appear on stderr in text/names mode and inside the result in JSON mode.

### `list hunters` {#list-hunters}

List connected hunters on a remote processor:

List all connected hunters:

<!-- i18n:skip -->

```bash
lc list hunters -P processor:55555 --tls-ca ca.crt
```

### `list filters` {#list-filters}

List filters configured on a remote processor:

List all filters:

<!-- i18n:skip -->

```bash
lc list filters -P processor:55555 --tls-ca ca.crt
```

List filters for a specific hunter:

<!-- i18n:skip -->

```bash
lc list filters -P processor:55555 --tls-ca ca.crt --hunter hunter-1
```

## Creating Filters with `lc set` {#creating-filters-with-lc-set}

The `set filter` command creates or updates filters on a processor (upsert semantics). It operates in two modes: inline and file.

### Inline Mode {#inline-mode}

Specify filter properties directly via flags:

Create a SIP user filter:

<!-- i18n:skip -->

```bash
lc set filter -P processor:55555 --tls-ca ca.crt \
  --type sip_user --pattern "alicent@example.com"
```

Create a DNS domain wildcard filter:

<!-- i18n:skip -->

```bash
lc set filter -P processor:55555 --tls-ca ca.crt \
  --type dns_domain --pattern "*.malware-domain.com"
```

Create a TLS JA3 fingerprint filter:

<!-- i18n:skip -->

```bash
lc set filter -P processor:55555 --tls-ca ca.crt \
  --type tls_ja3 --pattern e7d705a3286e19ea42f587b344ee6865
```

Create an IP CIDR range filter:

<!-- i18n:skip -->

```bash
lc set filter -P processor:55555 --tls-ca ca.crt \
  --type ip_address --pattern "192.168.1.0/24"
```

Create an exact RADIUS account filter with an explicit revision:

<!-- i18n:skip -->

```bash
lc set filter -P processor:55555 --tls-ca ca.crt \
  --type radius_username --pattern 'alice@example.test' --revision 1
```

MAC filters require the exact supported interpretation profile:

<!-- i18n:skip -->

```bash
lc set filter -P processor:55555 --tls-ca ca.crt \
  --type radius_mac --pattern '02-00-00-00-00-01' --revision 1 \
  --radius-mac-profile calling-station-id-uppercase-hyphen-v1
```

Create a filter with a custom ID and description:

<!-- i18n:skip -->

```bash
lc set filter -P processor:55555 --tls-ca ca.crt \
  --id voip-monitor-01 \
  --type sip_user --pattern "*456789" \
  --description "Monitor calls to 456789"
```

Target specific hunters:

<!-- i18n:skip -->

```bash
lc set filter -P processor:55555 --tls-ca ca.crt \
  --type sip_user --pattern "robb@example.com" \
  --hunters edge-01,edge-02
```

If `--id` is omitted, a UUID is auto-generated.

### File Mode (Batch) {#file-mode-batch}

Import multiple filters from a YAML file:

<!-- i18n:skip -->

```bash
lc set filter -P processor:55555 --tls-ca ca.crt -f filters.yaml
```

The YAML file uses the same format as the processor's filter file. Compound
RADIUS criteria must use file mode; see the
[RADIUS filter schema and example](../appendices/filter-reference.md#radius-filters).

### Filter Types {#filter-types}

| Category      | Common Types                                                           | Example Pattern       |
| ------------- | ---------------------------------------------------------------------- | --------------------- |
| **VoIP**      | `sip_user`, `phone_number`, `call_id`, `imsi`, `imei`                  | `alicent@example.com` |
| **DNS**       | `dns_domain`                                                           | `*.example.com`       |
| **TLS**       | `tls_sni`, `tls_ja3`, `tls_ja4`                                        | `*.example.com`       |
| **HTTP**      | `http_host`, `http_url`                                                | `*.example.com`       |
| **Email**     | `email_address`, `email_subject`                                       | `*@suspicious.com`    |
| **RADIUS**    | `radius_username`, `radius_mac`, `radius_attribute`, `radius_compound` | `alice@example.test`  |
| **Universal** | `ip_address`, `bpf`                                                    | `192.168.1.0/24`      |

For the complete list of all filter types, descriptions, wildcard patterns, and matching details, see [Appendix E: Filter Type Reference](../appendices/filter-reference.md).

### `set filter` Flags {#set-filter-flags}

| Flag                        | Description                                                |
| --------------------------- | ---------------------------------------------------------- |
| `--id`                      | Filter ID (auto-generated UUID if omitted)                 |
| `-t, --type`                | Filter type (see table above) — required in inline mode    |
| `--pattern`                 | Filter pattern — required in inline mode                   |
| `--description`             | Optional description                                       |
| `--enabled`                 | Enable the filter (default: true)                          |
| `--hunters`                 | Target specific hunter IDs (comma-separated)               |
| `-f, --file`                | YAML file for batch import                                 |
| `--revision`                | RADIUS filter revision; increment when changing the filter |
| `--radius-mac-profile`      | Required interpretation profile for `radius_mac`           |
| `--radius-operator-scope`   | Operator/NAS deployment scope                              |
| `--radius-profile-revision` | Deployment profile revision                                |
| `--radius-origin-node`      | Restrict RADIUS scope to an origin node                    |
| `--radius-source`           | Restrict RADIUS scope to a capture source                  |

## Removing Filters with `lc rm` {#removing-filters-with-lc-rm}

### Single Filter {#single-filter}

<!-- i18n:skip -->

```bash
lc rm filter --id myfilter -P processor:55555 --tls-ca ca.crt
```

### Batch Deletion {#batch-deletion}

Delete multiple filters from a file of IDs (one per line):

<!-- i18n:skip -->

```bash
lc rm filter -f filter-ids.txt -P processor:55555 --tls-ca ca.crt
```

The file format is simple — one filter ID per line, with `#` comments and blank lines ignored:

<!-- i18n:skip -->

```
# VoIP filters to remove
voip-monitor-01
voip-monitor-02

# DNS filter
dns-tunnel-detector
```

## JSON Output and Exit Codes {#json-output-and-exit-codes}

All remote commands output JSON to stdout (results) and stderr (errors). Output is pretty-printed when writing to a terminal, compact when piped.

### Exit Codes {#exit-codes}

| Code | Meaning            |
| ---- | ------------------ |
| 0    | Success            |
| 1    | General error      |
| 2    | Connection error   |
| 3    | Validation error   |
| 4    | Resource not found |

### Error Format {#error-format}

<!-- i18n:skip -->

```json
{
  "error": "processor address is required (use --processor or set remote.processor in config)",
  "code": "UNAVAILABLE"
}
```

## Scripting Examples {#scripting-examples}

### Health Check Script {#health-check-script}

<!-- i18n:skip -->

```bash
#!/bin/bash
status=$(lc show status -P processor:55555 --tls-ca /etc/lippycat/ca.crt \
  2>/dev/null | jq -r '.status')
if [ "$status" = "healthy" ]; then
    echo "OK"
else
    echo "UNHEALTHY: $status"
    exit 1
fi
```

### Monitor Hunter Count {#monitor-hunter-count}

<!-- i18n:skip -->

```bash
watch -n 5 'lc show status -P processor:55555 --tls-ca ca.crt | \
  jq "{total: .total_hunters, healthy: .healthy_hunters}"'
```

### Export Topology Snapshot {#export-topology-snapshot}

<!-- i18n:skip -->

```bash
lc show topology -P processor:55555 --tls-ca ca.crt \
  > topology-$(date +%Y%m%d).json
```

### Filter Lifecycle {#filter-lifecycle}

Create a filter:

<!-- i18n:skip -->

```bash
lc set filter -P processor:55555 --tls-ca ca.crt \
  --id suspect-01 --type sip_user --pattern "*456789"
```

Verify that it exists:

<!-- i18n:skip -->

```bash
lc show filter --id suspect-01 -P processor:55555 --tls-ca ca.crt
```

List all filters:

<!-- i18n:skip -->

```bash
lc list filters -P processor:55555 --tls-ca ca.crt
```

Remove the filter when done:

<!-- i18n:skip -->

```bash
lc rm filter --id suspect-01 -P processor:55555 --tls-ca ca.crt
```
