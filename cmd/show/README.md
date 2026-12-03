# Show Command - Processor Diagnostics

The `show` command displays information and diagnostics from running processors. Remote commands connect via gRPC and output JSON for easy parsing.

**Security:** TLS is enabled by default. Use `--insecure` for local testing without TLS.

## Commands

### Status

Show processor status and statistics.

On a processor that owns a reliable raw-packet custody store, `lc show status` includes `raw_packets.receiver`. Compare counters only for the same processor and `counter_epoch`. Opening the store starts a new epoch. Version 1 reports measured zeros explicitly. Older peers and processors without a terminal store omit the block.

`committed_packet_products` counts products at their first durable commit within the receiver epoch. The count advances before the processing checkpoint and still includes the commit if its receipt is lost. After a restart, the new epoch starts at zero while recovered records can still contribute to processing checkpoints. `committed_saturated` marks the count as a lower bound. Older receivers omit these two fields.

`checkpointed_packet_products` counts packet products after the receiver records successful processing, including recovered work. `duplicate_packet_products` counts the packet products in each already committed batch received again. `late_packet_observations` counts observations that precede the watermark for their source, session and capture epoch. A retry can count an observation again. Each counter has its own overflow marker (`checkpointed_saturated`, `duplicates_saturated` or `late_saturated`). Once true, the corresponding value is a lower bound for that epoch. Hunter sender attempts and acknowledgments remain under `stats.raw_packets.delivery` in `lc show hunter`.

```bash
# Show processor status (TLS with CA verification)
lc show status -P processor.example.com:55555 --tls-ca ca.crt

# Local testing without TLS
lc show status -P localhost:55555 --insecure
```

**Output:**

```json
{
  "processor_id": "central-proc",
  "status": "healthy",
  "total_hunters": 3,
  "healthy_hunters": 3,
  "warning_hunters": 0,
  "error_hunters": 0,
  "total_packets_received": 1250000,
  "total_packets_forwarded": 0,
  "total_filters": 5,
  "upstream_processor": ""
}
```

When media admission is enabled, `rtp_ebpf.scopes[].uncertainty` reports unique
unknown-call totals and overlapping reason counts. Duplicate counters count
messages with repeated singleton header groups, separately for CSeq, RSeq and
RAck; they are cumulative and distinct from active uncertainty. Do not sum
reason counts as a call total. `malformed_rseq` and `malformed_rack` count each
malformed header kind once per parsed message, including retransmissions; invalid
duplicate groups also count as conflicting duplicates.

`replay_guards` and `replay_guard_bytes` show per-domain usage, while
`replay_guard_capacity` and `replay_guard_byte_limit` are shared pool limits.
`replay_window_ns` is the configured protection window, `replay_unrecorded`
counts failed guard insertion attempts, and `replay_degraded_ns` is the remaining
domain-wide conservative interval. Zero remaining time means the interval is
inactive; sustained overload may extend it. Older peers omit these additive
fields. The additive
`degraded_duration_ns` reports current elapsed degradation for open, closed and
control-failed states; `open_duration_ns` retains cumulative confirmed-open time.
These fields contain no call identities, endpoint addresses or raw errors. See
[media admission diagnostics](../../docs/VOIP_EBPF_ADMISSION.md#failure-and-diagnostic-modes).

When overlap suppression is enabled, `packet_duplicates` includes a separate
nonzero numeric `counter_epoch` and an optional `counters_saturated` marker.
Compare cumulative counts only within one detector epoch. A true marker means
lower bounds, present false means no overflow was observed, and absence means
unknown. `claims` counts cache reservations; `expired` counts reclaimed entries
and `expired_pending` counts entries reclaimed before acceptance. Entry,
contributor and byte gauges count allocated cache state, including expired
entries awaiting cleanup. Status reads do not expire claims or release state.
Older peers can omit the additional fields. See
[overlap diagnostics](../../docs/manual/src/part3-distributed/media-selection.md#media-status).

When LI delivery is configured, status also includes `li_delivery` with aggregate
X2/X3 enqueue, written, dropped, retry, and queue-depth statistics. Its
`destinations` object is keyed by destination UUID and includes separate X2/X3
queue depths and capacities, oldest queued ages, drop reasons, connection errors,
and `x2_keepalive` / `x3_keepalive` health. `li_encoding` remains a separate set
of encoding counters. Unavailable LI telemetry is omitted.

`x2_enqueue_calls` and `x3_enqueue_calls` count successful asynchronous enqueue
calls, including calls with no eligible destinations; written and dropped
counters count destination copies, so fan-out prevents direct reconciliation.
Written means a completed local TLS write, and keepalive ACKs indicate control
responsiveness; neither proves the receiver accepted a product. Monitor queue age
for current delay and changes in cumulative drop counters for loss. Counters reset
on restart, and destination details disappear when that destination is removed.
See [LI delivery telemetry](../../docs/LI_INTEGRATION.md#delivery-telemetry) for
field semantics and troubleshooting.

`storage.filters` reports the actual managed snapshot owner as `yaml`,
`encrypted`, or `disabled`. LI-enabled processors also report `storage.li_state`;
its mode is `disabled` when administrative persistence is not configured. X2
journal storage appears at `li_delivery.x2_journal.storage`. These fields contain
no store paths, selectors, task/call identifiers, payloads, or key material.
Configured key IDs are public operator labels and should not contain sensitive
information. No `x3_journal` field is emitted until durable X3 ownership exists.

Each store reports `state` (`unopened`, `ready`, `faulted`, `closing`, `closed`),
`admission_blocked`, fixed fault categories, and the last mutation outcome.
Snapshot counters count backend **Save attempts**, so one administrative request
can increment them several times. X2 counters count accepted product persistence
attempts (including their checkpoints) and individual durable record removals;
they exclude startup repair and offline operations. `commits`, `definite_failures`,
`uncertain`, and `committed_cleanup_warnings` reset with the owner. A committed
cleanup warning means the data committed even though later cleanup reported an
error. Administrative `policy_fault_code=reconciliation_required` can block
admission while the physical store is still `ready`.

Encrypted owners expose the loaded active/prior key IDs and `key_usage`.
`reserved_invocations` and `reserved_blocks` include unused reservations that
will be consumed on restart; a block represents 16 bytes of authenticated or
encrypted accounting volume, including framing overhead. Remaining capacities
are conservative bounds, not exact record/payload capacities. Rotation is
recommended at 75% of either hard limit; ordinary mutations stop at 90%, with
the final allowance reserved for controls. The limits are `2^32` invocations and
`2^40` blocks. A faulted ledger cannot be used to resume writes merely because
its diagnostic remaining count is positive.

`key_usage.reservation_outcome` describes the ledger update, separately from
the object's `last_outcome`: an uncertain ledger write can prevent encryption
entirely, leaving the object definitely uncommitted. These persistence outcomes
are also distinct from delivery `uncertain_writes`/`uncertain_bytes`, which
describe ambiguous local transport writes. Status reads use in-memory snapshots
and do not wait for filesystem synchronization.

| Fault category                                                                         | Operator action                                                                                                  |
| -------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `key_exhausted`                                                                        | Rotate offline before further ordinary writes.                                                                   |
| `usage_ledger_fault`, `identity_mismatch`, `authentication_failed`, `invalid_envelope` | Stop admission and reconcile the original store, ledger and configured keys offline; do not recreate accounting. |
| `required_file_missing`, `ownership_conflict`, `permission_denied`                     | Check provisioning, exclusive ownership and private-directory/key permissions.                                   |
| `capacity_exhausted`                                                                   | Restore space/quota, then reconcile any uncertain operation.                                                     |
| `storage_error`, `reconciliation_required`                                             | Treat the reported outcome as authoritative; repair/reconcile storage before restarting the owner.               |
| `migration_required`                                                                   | Explicitly upgrade the legacy read-only journal offline.                                                         |
| `closed`                                                                               | The owner has shut down; construct a new validated owner to resume.                                              |

### Hunter

Show details for a specific hunter.

`stats.packet_analysis_lost_original_records` counts unpublished originals
lost during native HTTP, email and TLS analysis in hunter packet mode. A reporting
hunter can publish zero. Processor status reads the latest source report, and
the received-batch view uses the saved source snapshot. Both qualify the count
with the source counter epoch and saturation marker.

`stats.application_filter_rejected_packet_products` counts inputs that the
ordinary application matcher definitively excluded. It is a source counter
reported by hunter heartbeats and native tap status. The processor also retains
the sender’s snapshot on received packet batches. The count excludes provisional
protocol decisions and products admitted through independent selection. Compare
values in the same source epoch. A missing field means the source has supplied
no ordinary matcher verdict. Zero means it has evaluated that path and recorded
no exclusions. Exclusions are separate from transport loss and drop pressure.


For a reliable packet sender, `stats.raw_packets.spool_losses` reports packet products lost to spool exhaustion, an oversized record, expiry or operator purge. The spool retains the counts across restarts. Check `unmeasured_records` for earlier losses with unknown packet counts and compare snapshots within the same `counter_epoch`. [Retained custody diagnostics](../../docs/manual/src/part3-distributed/processor-failover.md#inspect-retained-custody).

```bash
# Show a specific hunter (TLS with CA verification)
lc show hunter --id edge-01 -P processor.example.com:55555 --tls-ca ca.crt

# Local testing without TLS
lc show hunter --id edge-01 -P localhost:55555 --insecure
```

> **Note:** To list all connected hunters, use `lc list hunters -P processor:55555 --tls-ca ca.crt`.

**Output (list):**

```json
[
  {
    "hunter_id": "edge-01",
    "hostname": "capture-node-1",
    "remote_addr": "10.0.1.10:45678",
    "status": "healthy",
    "connected_duration_sec": 3600,
    "interfaces": ["eth0"],
    "stats": {
      "packets_captured": 500000,
      "packets_matched": 12500,
      "packets_forwarded": 12500,
      "packets_dropped": 0,
      "buffer_bytes": 1048576,
      "active_filters": 3
    },
    "capabilities": {
      "filter_types": ["sip_user", "ip_address"],
      "gpu_acceleration": true,
      "af_xdp": false
    }
  }
]
```

### Topology

Hunter and topology JSON publish `memory_rss_available` and `memory_limit_state` with the existing memory byte fields. `memory_limit_state` uses `0` for unavailable, `1` for unlimited, and `2` for finite. The availability flag distinguishes measured zero RSS from a missing observation.

Show the complete distributed topology.

```bash
# Show full topology (TLS with CA verification)
lc show topology -P processor.example.com:55555 --tls-ca ca.crt

# Local testing without TLS
lc show topology -P localhost:55555 --insecure
```

**Output:**

```json
{
  "processor_id": "central-proc",
  "address": ":55555",
  "status": "healthy",
  "hierarchy_depth": 0,
  "reachable": true,
  "hunters": [...],
  "downstream_processors": [
    {
      "processor_id": "region-east",
      "address": "10.0.2.1:55555",
      "status": "healthy",
      "hierarchy_depth": 1,
      "reachable": true,
      "hunters": [...]
    }
  ]
}
```

### Filter

Show filter details (see `cmd/filter` for full filter management).

```bash
# Show a specific filter (TLS with CA verification)
lc show filter --id myfilter -P processor.example.com:55555 --tls-ca ca.crt

# Local testing without TLS
lc show filter --id myfilter -P localhost:55555 --insecure
```

### Config

`show config` prints a local JSON settings map with inline credentials replaced by `[REDACTED]`. API-key records and credential subtrees are redacted before serialization; key file paths and public key IDs remain visible. The live configuration is not changed.

```bash
lc show config
lc show config --effective --source live
lc show config --effective --source offline
lc show config --effective --protocol voip --source live
lc show config --effective --protocol email --source offline
```

With `--protocol voip`, the report shows requested port-list text, effective SIP ports as integers and inclusive RTP ranges as pairs. An empty effective list means the operator supplied no restriction for that setting.

The effective report shows `hunter.filter_policy.mode` for live and offline capture. Its value is `processor` for processor-owned filters or `shared` for a signed shared policy.

The version 1 report from `show config --effective --source live` includes requested and effective values, units, source, scope and applicability. Use `--source offline` to inspect `hunter.offline.repeat_count` (total passes, default `1`) and `hunter.offline.pace` (timestamp pacing, default `false`). Both show a null effective value for live capture. Live capture settings are inapplicable offline.

The batch queue row gives the resolved capacity in batches. Hunter construction
creates the channel before inspecting replay files or opening the packet spool.
If the Go runtime rejects the channel size, startup returns an error naming
`hunter.batch_queue_size`.

The common and VoIP reports include the source and startup values for
`hunter.voip_filter.enabled`, `hunter.voip_filter.gpu_backend` and
`hunter.voip_filter.gpu_batch_size`. Dedicated VoIP always enables its matcher.
An explicit batch size of zero stays zero. The local report uses its own
build's defaults and marks device availability as `unavailable`. Other
protocol contexts reject explicit GPU settings.

For live best-effort packet delivery, `hunter.disk_buffer.enabled` controls whether `hunter.disk_buffer.max_mb` takes effect. Reliable packet delivery uses its own spool, and best-effort file replay uses a memory queue. For those profiles both legacy disk buffer rows are inactive. Enabling the legacy buffer produces the same configuration error as hunter startup.

For `hunter.capture_payload_bytes`, `regular_input_payload_limit_bytes` shows how much of the configured pool regular input can occupy. A one-byte pool reports zero for regular input. The SIP priority lane can use the full pool. Both limits are available before capture starts.

The report shows three independent detector limits for live and offline capture. `detector.max_flows` counts flows, `detector.max_cache_entries` counts cached results, and `detector.max_sip_ip_pairs` counts SIP endpoint pairs.

For hunters that process SIP, `voip.sip_retained_payload_bytes` and `voip.sip_retained_metadata_bytes` show the separate byte limits shared across the producer’s SIP buffers. The report shows the configured limits for both live capture and file replay.

Use `--protocol voip` to inspect the TCP settings for `hunt voip`. The report shows `voip.max_streams` for packet capture and TCP-capable event capture, in live capture or file replay. Both directions share one slot and zero means unlimited. The live reader uses `voip.tcp_sip_idle_timeout` after receiving data. A request of `0s` selects 120 seconds, shown as `120000000000` nanoseconds. File replay uses recorded time for parser retention, so the live timeout has a null effective value. UDP-only event forwarding leaves both TCP settings inactive.

The `hunter.voip.udp_only` row shows whether dedicated VoIP capture is restricted to UDP. It reports the selected boolean and its source for live capture and file replay in packet and event forwarding modes. The default is `false`. A CLI value, including `--udp-only=false`, overrides `LIPPYCAT_HUNTER_VOIP_UDP_ONLY` and the selected YAML value.

For live and offline VoIP capture, `voip.call_expiration_time` shows the inactive-call timeout as a duration and in nanoseconds. It applies to UDP-only capture as well. A source of `default` means the active VoIP profile supplied the timeout. The balanced profile uses `5m`.

The `hunter.voip.sms` rows show the multipart assembly limits, lifetime and
pending keyword-selection limits for live and offline VoIP capture. SMS limits
are inactive when SIP signalling is disabled. The two pending limits are active
when inline keywords are configured. They show `conditional` with a null
effective value when the keyword file is the only configured source. The report
does not read the file or reveal its name or keywords.

For TCP-capable VoIP event forwarding, the report applies the hunter startup
requirements for matched signalling, local media selection and ordinary
capture authority. An incompatible configuration results in a field-safe error.
The checks apply to live capture and file replay.

Use `--protocol voip` to resolve the three VoIP original-preservation settings. Other protocol contexts retain the requested value and source, with status `unsupported` and a null effective value.

In live packet mode, the report rejects requested VoIP original preservation
when plaintext is enabled or TLS verification is disabled. Hunter startup
checks the certificate files and authenticates the peer.

Add `--protocol email` to report the selected mail protocols, plaintext server ports and body preview settings for `hunt email`. The report shows a null effective value for ports outside the selected protocol. Body preview settings apply to SMTP and POP3, and the per-message byte limit becomes effective when body capture is enabled. Message selectors stay outside the report.

Add `--protocol dns` to report typed DNS server ports, UDP-only capture, the retained byte limit and the TCP session limit. The TCP session limit is inactive during UDP-only capture. Add `--protocol tls` to report the selected TLS server ports. Both contexts use the startup validation for the selected forwarding mode.

For `--protocol tls` in packet mode, `events.reassembly.max_retained_bytes` has scope `hunter_tls_packet_retention`. The native TLS packet owner uses this allowance for retained originals, reassembly and selection evidence.

Add `--protocol http` to report server ports, session limits, retained bytes, and per-message framing bytes from the HTTP hunter startup settings. The retained-byte scope follows the forwarding mode. Packet forwarding accounts for retained originals, framing, metadata, and selection proofs. Event forwarding accounts for framing, provenance, and parser workspace. `hunter.http.capture_body` controls preview capture. When it is disabled, `hunter.http.max_body_size` retains its requested value and source with a null effective value. Both live capture and file replay show these settings. In event mode, the report checks the framing envelope and minimum parser reservation that hunter startup requires.

In packet mode, `lc show config --effective --protocol http` checks the same framing and fixed processor workspace as `hunt http` for live capture and file replay.

Add `--protocol radius` to report the selected UDP capture ports and ordinary transaction association limits. Effective capture ports include 1812 and 1813. The timeout, quiet guard, cleanup interval and candidate limits apply to both packet and event forwarding in a dedicated RADIUS hunter.

The effective hunter report shows which source set `LIPPYCAT_PRODUCTION`, `hunter.insecure` and `hunter.tls.skip_verify`. Use `LIPPYCAT_HUNTER_INSECURE` and `LIPPYCAT_HUNTER_TLS_SKIP_VERIFY` for environment overrides. With plaintext transport, certificate verification has a null effective value. Conflicting transport settings cause an error before capture.

For live capture and file replay, `hunter.forward_mode` selects `packets` (the default) or `events` before processor negotiation. In packet mode, `hunter.packets.delivery_profile` selects `best_effort` (the default) or `reliable`. In event mode, `hunter.events.delivery_profile` selects `reliable` (the default) or `memory_only`. The report preserves the requested spelling. For example, a request for `MEMORY-ONLY` appears as `memory_only` when active. The unused profile shows `inactive`, its requested value and source, and a null effective value.

Both forwarding modes use `hunter.failover.attempt_timeout` to limit each processor connection attempt. The default request of `10s` appears as `10000000000` effective nanoseconds. After a disconnect, `hunter.failover.reconnect_attempts` sets how many times to retry the active processor before choosing another candidate. The default is `1`. Set it to `0` to skip that retry. The corresponding hunter flags are `--processor-attempt-timeout` and `--processor-reconnect-attempts`.

Each failed processor candidate has its own exponential retry delay. `hunter.failover.retry_initial` sets the initial delay (default `1s`) and `hunter.failover.retry_max` sets its ceiling (default `1m`). The initial value must be positive and at most the ceiling. The report shows each duration in nanoseconds. The scheduler adds jitter when choosing the actual delay. Configure these values in YAML or override them with `LIPPYCAT_HUNTER_FAILOVER_RETRY_INITIAL` and `LIPPYCAT_HUNTER_FAILOVER_RETRY_MAX`.

The `promiscuous` row shows whether the hunter requests promiscuous mode on each live capture handle. Its effective value is null for offline input. For both sources, `hunter.no_filter_policy` shows how the hunter handles a published policy with no applicable selectors. The default `deny` selects no packets. An explicit `allow` selects packets within the other capture and forwarding restrictions.

For live capture and file replay, `esp_null` enables explicit ESP-NULL decoding. When it is enabled, `esp_heuristic` shows `inactive`. The report retains the requested heuristic value and its source. The integrity check value size, `esp_icv_size`, applies in either decoding mode. Its default `-1` selects automatic detection. Fixed sizes are `0`, `8`, `12` and `16` bytes. When both modes are disabled, the size shows `inactive` with a null effective value. An invalid size still fails validation.

`hunter.events.spool.max_bytes` limits logical pending bytes in the hunter event spool. The default is `1073741824` bytes (1 GiB). An explicit `0` removes the total byte limit. `hunter.events.spool.max_age` limits how long batches may remain in the spool. Its requested value is a Go duration string and its effective value is an integer in nanoseconds. The default is `24h0m0s` (86400000000000 ns). An explicit `0s` disables age-based expiry.

Both rows report the source of the selected value. An explicit flag has highest priority, followed by the environment variable, the selected configuration file and the default. For live and offline input, both rows are `active` when event forwarding is configured, with reliable or memory-only delivery. With packet forwarding configured, both are `inactive` and show the requested value and its source with a null effective value. The report uses the configured mode before negotiation.

`hunter.events.spool.exhaustion_policy` controls which event batches the hunter drops when a spool limit is reached. `drop_oldest` (the default) removes the oldest retained batches to make room. `drop_new` rejects the incoming batch. The report preserves the requested spelling and shows the effective policy in lowercase. An explicit empty string selects `drop_oldest`. The policy applies to live and offline event forwarding with either `reliable` or `memory_only` delivery. Packet forwarding shows a null effective policy. Set it with `--event-spool-exhaustion-policy`, `LIPPYCAT_HUNTER_EVENTS_SPOOL_EXHAUSTION_POLICY` or the configuration file, in that order of precedence.

For reliable packet forwarding, the six limits under `hunter.packets.spool` apply to live capture and file replay. A requested `0` for `max_bytes` or `max_age` means unlimited. The report shows age as a Go duration and the effective value in nanoseconds. For `max_record_bytes`, zero selects 4 MiB. For `max_read_bytes`, zero selects the larger of 16 MiB and the effective record limit. For `max_records` and `max_loss_ranges`, zero selects 4096 each.

Use the configuration file or a `LIPPYCAT_HUNTER_PACKETS_SPOOL_` environment variable with the setting name in uppercase, such as `LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_RECORDS`. The environment takes precedence. Best-effort packet delivery and event forwarding show these rows as inactive with null effective values. Setting a packet spool limit explicitly requires reliable packet forwarding.

The offline view includes all six `hunter.offline.max_*` reader limits. It shows the temporary storage limit as inactive because hunter file replay streams in source order. The live view marks the reader limits inapplicable. The report displays configured limits without opening or printing input paths.

The view also includes existing SIP scheduling and IP fragment reconstruction settings. SIP promotion capacity counts bidirectional flows; promotion idle time and fragment stale ages are shown as Go duration strings and effective nanoseconds. Cleartext SIP ports retain their requested decimal strings, while effective ports are normalized and deduplicated; they are inactive when port hints are disabled. The `ipv4_defrag` and `ipv6_defrag` ceilings cover separate family pools. All live capture domains in one activation or all files in one ordered pass share their family’s pool. Each datagram also has its own fragment cap. IPv4 sweep intervals and both families’ reconstruction limits apply to live and offline capture. The source label identifies the selected configuration layer with the same precedence as startup. These are configured limits and scheduling settings, not measurements of allocated memory, retained fragments or a running capture backend.

The effective view uses the same strict common-resource resolver as hunter startup. It does not query a running hunter or open capture devices, stores or listeners. Backend measurements remain unavailable before capture starts. A `viper` source means the public configuration API cannot determine whether the selected value came from a file, a programmatic override or a registered default. Other protocol-specific analyzer budgets and other roles are outside this view.

If configuration cannot be serialized safely, the command fails without printing its values.

## Connection Flags

All remote commands support these flags. **TLS is enabled by default.**

| Flag                | Description                                                     |
| ------------------- | --------------------------------------------------------------- |
| `-P, --processor`   | Processor address (host:port) - **required**                    |
| `--insecure`        | Allow insecure connections without TLS (must be explicitly set) |
| `--tls-ca`          | Path to CA certificate file                                     |
| `--tls-cert`        | Path to client certificate file (mTLS)                          |
| `--tls-key`         | Path to client key file (mTLS)                                  |
| `--tls-skip-verify` | Skip TLS certificate verification (INSECURE - testing only)     |

## Usage Examples

### Health Check Script

```bash
#!/bin/bash
# Check processor health (assumes TLS config in environment or config file)
status=$(lc show status -P processor:55555 --tls-ca /etc/lippycat/ca.crt 2>/dev/null | jq -r '.status')
if [ "$status" = "healthy" ]; then
    echo "OK"
else
    echo "UNHEALTHY: $status"
    exit 1
fi
```

### Monitor Hunter Count

```bash
# Watch hunter connections (local testing)
watch -n 5 'lc show status -P localhost:55555 --insecure | jq "{total: .total_hunters, healthy: .healthy_hunters}"'
```

### Export Topology

```bash
# Save topology to file
lc show topology -P processor:55555 --tls-ca ca.crt > topology-$(date +%Y%m%d).json
```

## Error Handling

Remote command errors are output as JSON to stderr with appropriate exit codes:

```json
{ "error": "processor address is required", "code": "UNAVAILABLE" }
```

| Exit Code | Meaning          |
| --------- | ---------------- |
| 0         | Success          |
| 1         | General error    |
| 2         | Connection error |
| 3         | Validation error |
| 4         | Not found        |

## See Also

- [cmd/filter/README.md](../filter/README.md) - Filter management commands
- [docs/DISTRIBUTED_MODE.md](../../docs/DISTRIBUTED_MODE.md) - Distributed architecture
- [docs/SECURITY.md](../../docs/SECURITY.md) - TLS/mTLS configuration

LI delivery status also includes `queue_bytes`, `dropped_bytes`, per-destination
X2/X3 queued and in-flight bytes and byte capacities, `x3_expired`, and
`dropped_bytes_by_reason`. Independent `x2_journal` and `x3_journal` report byte pressure,
`pending`/`persisted`/`held`, `approved`/`retained` gauges and
`expired`/`revoked`/`rejected` counters. Each journal reports its own storage fault,
commit uncertainty and encryption usage separately from transport uncertainty.
Pending admission is not a durability
acknowledgement; held records require explicit replay authorization.

LI-enabled processor status includes `li_definitions` with aggregate `incomplete`,
`pull_only`, `conflicts`, `unknown_windows`, and `open_ended` gauges plus a
manager-lifetime `repairs` counter. Strict candidates contribute to incomplete
counts; unknown mediation windows are distinct from explicitly open-ended
definitions. The object is absent when LI is disabled or unavailable, and never
contains task, target, or destination labels.
