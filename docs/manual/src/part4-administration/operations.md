# Operations Runbook {#operations-runbook}

This chapter covers deploying, monitoring, and maintaining lippycat in production. It includes systemd service configuration, health checks, log management, incident response, and maintenance procedures.

## Deployment {#deployment}

### System Requirements {#system-requirements}

| Requirement | Minimum                   | Recommended                     |
| ----------- | ------------------------- | ------------------------------- |
| RAM         | 4 GB                      | 8 GB (high-volume)              |
| Disk        | Depends on PCAP retention | ~1 GB per 1,000 VoIP calls      |
| Network     | Interface access          | Dedicated monitoring interface  |
| Privileges  | `CAP_NET_RAW`             | `CAP_NET_RAW` + `CAP_NET_ADMIN` |
| Libraries   | libpcap                   | libpcap-dev                     |

### Install the Binary {#install-the-binary}

Build from source:

<!-- i18n:skip -->

```bash
make build-release
```

<!-- i18n:skip -->

```bash
sudo cp bin/lc /usr/local/bin/
```

<!-- i18n:skip -->

```bash
sudo chmod +x /usr/local/bin/lc
```

Grant capture capabilities to avoid running as root:

<!-- i18n:skip -->

```bash
sudo setcap cap_net_raw,cap_net_admin=eip /usr/local/bin/lc
```

### Create Configuration {#create-configuration}

<!-- i18n:skip -->

```bash
sudo mkdir -p /etc/lippycat/certs
```

<!-- i18n:skip -->

```bash
sudo cp config.yaml /etc/lippycat/
```

<!-- i18n:skip -->

```bash
sudo chown root:root /etc/lippycat/config.yaml
```

<!-- i18n:skip -->

```bash
sudo chmod 600 /etc/lippycat/config.yaml
```

### systemd Services {#systemd-services}

#### Standalone Capture (Sniff) {#standalone-capture-sniff}

<!-- i18n:skip -->

```ini
# /etc/systemd/system/lippycat.service
[Unit]
Description=lippycat Network Traffic Capture
After=network.target

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/lc sniff voip -i eth0 --config /etc/lippycat/config.yaml
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

#### Processor Node {#processor-node}

<!-- i18n:skip -->

```ini
# /etc/systemd/system/lippycat-processor.service
[Unit]
Description=lippycat Processor Node
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/lc process \
  --listen 0.0.0.0:55555 \
  --tls-cert /etc/lippycat/certs/server.crt \
  --tls-key /etc/lippycat/certs/server.key \
  --per-call-pcap --per-call-pcap-dir /var/capture/calls \
  --filter-file /etc/lippycat/filters.yaml
Restart=always
RestartSec=5
LimitNOFILE=65536
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

#### Hunter Node {#hunter-node}

<!-- i18n:skip -->

```ini
# /etc/systemd/system/lippycat-hunter.service
[Unit]
Description=lippycat Hunter Node
After=network.target

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/lc hunt voip -i eth0 \
  --processor processor.internal:55555 \
  --tls-ca /etc/lippycat/certs/ca.crt
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

#### Enable and Start {#enable-and-start}

<!-- i18n:skip -->

```bash
sudo systemctl daemon-reload
```

<!-- i18n:skip -->

```bash
sudo systemctl enable lippycat-processor
```

<!-- i18n:skip -->

```bash
sudo systemctl start lippycat-processor
```

<!-- i18n:skip -->

```bash
sudo systemctl status lippycat-processor
```

## Health Checks {#health-checks}

A terminal hunter capture, producer, storage or setup failure preserves its first cause before shutdown begins. The hunter returns that cause after capture, workers and stores finish cleanup. Later failures or healthy processor acknowledgements do not clear it. Any heartbeat still sent reports `ERROR` ahead of `STOPPING` or queue/drop warnings.

Native cleanup and final resource-close failures remain visible in the hunter command result alongside the original run error. Inspect every reported cause when cleanup fails; a retry failure does not replace or hide an earlier failure.

Once hunter shutdown fences capture admission, reconnects and later policy setup cannot reopen a source. Originals already accepted retain their capture identity until their owners release them. Delivery and cleanup continue to follow the existing cancellation behavior.

A newly registered hunter starts at `WARNING` pending a source health report. Not-connected, idle, connecting, negotiating, retrying, waiting and unknown producer states remain `WARNING` until ready. A terminal or source fault has highest priority as `ERROR`; otherwise cancellation or a stopping/stopped producer reports `STOPPING`. Only a connected producer with permitted capture authority proceeds to the existing pressure/drop checks and `HEALTHY` status.

`WARNING` can also mean blocked capture authority while transport remains connected. An expired required authority produces a recoverable warning without canceling the run, latching a terminal failure or renewing authorization. A freshly accepted policy can restore readiness. A warning therefore does not by itself establish queue overload.

After source EOF, a finite hunter reports `WARNING` while accepted packet output drains, unless a source or terminal fault requires `ERROR`. Queued originals retain their capture epoch; EOF neither replaces their authority nor renews it. After readers, protocol finalizers and reliable custody/loss coverage settle, clean EOF reports `STOPPING`; a source corruption error keeps `ERROR` precedence.

Finite completion publishes a final heartbeat through the active generation’s sole sender and waits for that request’s own acknowledgement before success and transport teardown. An earlier periodic acknowledgement cannot satisfy it. The existing send timeout (5 seconds by default) bounds the entire final-status queue/send/acknowledgement operation, not the preceding capture or custody drain. Caller cancellation interrupts the wait. Failed final publication returns an error, joined with any source error, rather than clean success. The post-custody `raw_packets` snapshot exposes the acknowledged sequence and retained queue in processor status/topology and CLI JSON; an absent legacy snapshot is unavailable, not a measured zero.

Committed losses under configured retention policies and ordinary user cancellation are nonfatal. Cancellation during a policy transition is benign only when no storage failure accompanies it. Terminal event-sink faults and live event-producer sequence exhaustion stop the run. Sequences never wrap and identities are never fabricated; the final valid identity remains eligible to drain.

A capture read failure after readiness preserves its source and original backend cause, cancels peer readers, and returns after reader cleanup joins. Live reader EOF is a fault; offline EOF and intentional cancellation are benign. Capture errors expose safe source and operation text without including backend diagnostic text. Tap preserves the same checked cause, and the generic live `sniff` command reports checked capture failures to its caller.

A terminal connection-manager configuration failure stops the hunter even while it waits for shared policy or event negotiation. A processor candidate rejecting authentication, TLS, policy or the requested profile remains an attempt failure and follows the configured failover behavior; it does not by itself make every candidate unusable. Selection status keeps the last attempt failure through cooldown and reports ingress/policy negotiation only after successful registration.

New hunters offer heartbeat generation version `1`. A compatible processor selects version `1` and issues an opaque 32-byte token for that registration. Every heartbeat echoes the token; the stream keeps one hunter ID and token, with only one active heartbeat stream per registration. A heartbeat with a wrong or obsolete token, including a delayed first heartbeat from an old registration, is rejected before health or statistics change. Malformed or unsupported negotiation fails closed. The private, ephemeral token correlates stream ownership; it does not replace authentication or capture authorization.

Version `0` with an empty token remains an explicit legacy compatibility mode; a new hunter logs `WARN` when it is selected. A new processor pins an established legacy stream to its original registration and refuses it after replacement, but a delayed first legacy heartbeat remains unfenced. Legacy compatibility therefore does not provide the negotiated generation guarantee. Heartbeat fencing changes no packet custody or event delivery contract.

Shutdown may close the heartbeat stream before a final `ERROR` reaches the processor. Inspect local exit errors and logs; remote status does not guarantee the terminal cause, freshness or transport generation.

An ordinary hunter route replacement preserves capture-owned call state. Closing the old forwarding owner waits for authorized observed state changes already in progress. After closure, that owner rejects delayed callbacks and policy changes even if shared capture authority later resumes.

Equivalent policy renewals that change only revision metadata refresh the current matcher references, including RADIUS revisions, without restarting capture, TCP framing or event production. Selection proofs and call lifetimes survive these renewals. Changes to predicates, authority, group, scope or task generation still require a policy boundary; an actual policy replacement remains rejected during an active finite file pass.

### Capture totals {#capture-totals}

The source's `packets_captured` total counts each successfully read original record before reconstruction, selection or queue admission. Queue refusal, deferred fragments and the absence of a connected consumer do not erase those captures. Reconstructed SIP packets, derived views, events and transport retries do not add captures. The cumulative total lasts for one hunter or tap run and survives route or capture-buffer replacement.

Hunter cumulative capture, selection, forwarding and stage counters report an opaque `counter_epoch` for the source collector lifetime. Compare cumulative snapshots only within the same reported epoch; an empty epoch means continuity is unknown. `counters_saturated: true` makes scoped totals lower bounds; a reported `false` means no overflow was detected, while an absent field means unknown. This scope includes capture-buffer drops and demotions, but excludes queue/resource gauges and the separately scoped raw-delivery, detector and media counters. Retained raw batches preserve their historical metadata on replay. Native tap omits unsupported metadata. Remote statistics warn on saturation and suppress the drop-rate heuristic; node activity resets its comparison when the epoch changes.

When local analysis is active, the source saturation marker also retains overflow observed in direct analysis, retention-refusal and DHCP/NTP diagnostic counters. Association diagnostics count outcomes and removed entries rather than lost packets; their overflow does not add analysis losses or packet drops. Reading status never clears the marker or expires association state.

Kernel receive/drop statistics and the processor's received-packet total have separate populations. A processor can receive fewer products than original source records, particularly with fragment reconstruction or event forwarding. Legacy drop counters can overlap; summing them does not yield a unique count of lost original packets.

`capture_queue_retired_packet_products` counts queue-owned `PacketInfo` products abandoned before selection: input lanes, an in-flight merger, output cleanup and a dequeued consumer product retired before protocol processing. It excludes progress markers, successful SIP demotion and cancellation before queue ownership. Hunter and tap keep this cumulative source-lifetime counter across buffer replacement; overflow saturates it and sets the counter saturation marker. It is independent of selected forwarding `retirement_discards` and is not added to legacy drop aggregates. Hunter sends it in packet batches and heartbeats; processor status, CLI JSON and remote Statistics distinguish a reported zero from unavailable legacy data. These are stage observations, not unique lost original packets; do not sum repeated snapshots.

A product already owned by the capture queue and dequeued by forwarding is also counted in `capture_queue_retired_packet_products` when the existing production or capture gate refuses it before protocol processing. The refused product never reaches protocol processing or selection; its payload reservation is released once. The gates retain their existing order and clock behavior. Their boolean refusal does not distinguish shutdown, destination blocking, expired authority or a publication gap. This observation adds no new legacy-drop increment and does not count an unadmitted capture attempt.

In event mode, the hunter reports a queued packet retired before analysis in `capture_queue_retired_packet_products`. A stale capture epoch or expired capture authority also increments the legacy drop total. A blocked event destination increments only the retirement counter. The processor exposes these cumulative counts in hunter status and topology. No event has been created at this stage.

During file replay, a failure finishing the previous input can prevent the hunter from processing the next packet it has already dequeued. The hunter counts that packet once in `capture_queue_retired_packet_products`. A failure publishing work after the packet entered analysis does not increment this counter. The processor exposes the source counter in hunter status and topology.

Retirement discards cover selected packet-product envelopes abandoned before downstream handoff when their local owner closes or is canceled. Heartbeat and packet-batch values are alternative cumulative snapshots for the same source lifetime: never sum snapshots or add `retirement_discards` to the existing `packets_dropped` aggregate. Backpressure alone does not increment this counter. It does not account for every shutdown or revocation discard, and a remote snapshot may precede the final close.

Best-effort route cleanup joins the sender and producer before settling admitted packet-product envelopes still queued in its transient disk buffer. Those envelopes, and an already dequeued batch canceled before send admission, contribute once to `retirement_discards`. Batches in the shared memory queue remain available to a successor route. A failed RPC send already counted as a delivery drop is not counted again as retirement. This does not reset selection authority or discard reliable custody records.

Disk read, corruption or normalization failures with known packet-product counts contribute to the legacy mixed post-capture drop aggregate, separately from retirement and actual queue admission refusals. When corrupt records have no trustworthy packet count, logs identify the affected records without guessing packet counts. Failed cleanup retains the live owner’s disk-byte charge and blocks further disk admission for that owner; errors remain visible without inventing packet counts. This accounting does not change the transient disk format or provide a new delivery guarantee.

`shutdown_discarded_packet_products` counts forwarding products discarded at the final publication cutoff or during final cleanup. A graceful stop can still drain accepted work. `manager_retirement_discarded_packet_products` counts products discarded when a forwarding manager retires during the run. A batch carried over to its successor counts only if a later owner discards it. Native tap reports its local shutdown count and omits the manager count.

A reliable hunter can finish storing selected packets while shutdown drains. If the final publication deadline passes or the drain is aborted after selection, the hunter counts the surviving packet products in `shutdown_discarded_packet_products`. Those products receive no spool sequence number. Products rejected during selection are counted separately.

Both counters use the source counter epoch and can overlap the legacy drop and retirement totals. Read them separately from queue refusals and selection revalidation. In processor status and received-batch reports, zero means the source measured no discards of that cause. An omitted value means unavailable. A batch sealed before cleanup can report less than a later heartbeat.

`forwarding_representation_refused_packet_products` counts selected packets discarded before a best-effort send when the peer cannot represent a link type, original packet view or replay provenance. If one packet makes the batch unsendable, the count includes every packet still in that batch. Check the hunter heartbeat or the next received batch report for the cumulative count. An absent field means this source does not report the measurement.

A best-effort hunter reports two causes of packet drops before a send starts. `best_effort_no_stream_packet_products` counts every packet product in a dequeued batch discarded because the sender had no stream. `best_effort_encoding_error_packet_products` counts the products left after selection when the sender discards a batch because local encoding or validation failed. An unsupported peer format has its own counter, `forwarding_representation_refused_packet_products`. A call to `Send` that returns an error contributes to `send_error_packet_products`. Each cause is already included in the legacy drop total.

Read the two counters in the hunter heartbeat to see the latest report available to the processor. The received-batch report shows their values when the hunter sealed that batch. Compare values within the same source counter epoch. Zero records a measured absence of drops for that cause. An omitted field means the measurement is unavailable, including on native tap and reliable-only sources.

### Normalized event transport {#normalized-event-transport}

Confirm event-mode negotiation in node logs, generate a known DNS or HTTP
transaction, and find it in the processor structured log and TUI event timeline.
Alert on producer spool or processor WAL exhaustion, rejected batches,
compatibility omissions, and event sequence gaps. Verify local tap PCAP
separately when packet evidence is required.

TUI subscription version 1 starts at a live boundary and never replays a
disconnect interval. A reconnect gap is expected after interruption. It differs
from **local eviction**, where the bounded TUI ring removes an older row that had
already arrived. Transport loss affects completeness; eviction affects only the
display window.

During rolling upgrades, update processors before event producers and keep packet mode as the compatibility baseline. Packet fallback is limited to explicitly unbound `memory-only` compatibility mode. Keep sensitive-field and file-metadata gates disabled unless required, and protect event spools, WALs, logs, and TUI transport as capture evidence.

With `event_stream_registration_version` set to `1`, each ordinary event stream presents the generation issued at registration. The sender waits for confirmation before offering a retained batch. When a registration is replaced, an old stream or a delayed `Open` can return `ABORTED`. The sender retries under a fresh registration. With version `0`, an updated receiver binds the stream to the registration current when `Open` arrives. A delayed legacy request can therefore bind to a replacement with the same peer and profile.

### Event loss reports during PAUSE {#event-loss-reports-during-pause}

Event producers and processor relays negotiate `loss_report_version: 1` during registration. This enables `ReportEventLosses` to carry an immutable original loss-only batch while `PAUSE` blocks ordinary event sending, even with earlier payload retained. Its receipt acknowledges only that report: it advances no ordinary batch/event frontier or cumulative ACK and removes no sender spool record. The original carrier remains pending and is sent unchanged in ordinary order after `RESUME`; only an ordinary cumulative ACK retires it. Reports do not release data admission or reset its `SLOW` timer. Peers selecting version `0` retain ordered loss delivery and provide no independent loss progress through `PAUSE`.

Each report is bound to the current hunter or relay registration generation and the original source, producer session, batch sequence and SHA-256 digest. A relay must be authorized for the reported origin. Reconnect reoffers retained carriers under the new registration generation; exact duplicate carriers are counted once at the receiver. Memory-only receipts are volatile, while reliable receipts survive receiver restart in the loss-receipt sidecar. Neither receipt guarantees downstream analysis or end-to-end delivery.

Reliable report receipts live under `--event-ingress-wal-dir` in the versioned `loss-receipts` sidecar. The ordinary ingress WAL and receipt sidecar share `--event-ingress-wal-max-bytes`; memory-only receipt tracking also uses this configured byte bound. Receipt storage retains deduplication evidence instead of evicting entries when full, and refuses new reports at the limit. Temporary replacement workspace is outside this bound, so monitor filesystem space separately. A durability-uncertain commit blocks further report mutation and ordinary ingress until the same storage is reopened for recovery.

If an ordinary event append fails, the processor truncates the WAL to its previous size and syncs it before allowing a retry. If rollback also fails, ordinary batches and loss reports receive no acknowledgements. Preserve the directory and restart with the same destination. Recovery syncs the WAL, replays complete records and removes a torn final record before admission resumes.

Legacy unbound receivers record sparse loss custody with storage version `2`. Bound receivers keep checkpoint version `3` and retain sparse custody version `2` inside that ownership envelope. Deleting the loss-receipt sidecar or changing a version is not a downgrade procedure. Upgrade receiving processors before hunters and processor relays, and preserve the entire ingress directory for recovery with a compatible binary.

`ProcessorStats.event_loss_reports` exposes `version`, `durable`, `unique_reports`, per-kind loss counts, `retained_reports`, `retained_bytes`, `max_bytes`, `uncertain` and `saturated`. Queue losses combine dispatch and buffer reports; transport losses include reconnect reports. These are receiver observations of distinct immutable carriers, separate from hunter heartbeat snapshots and successful payload delivery. Different carriers can contain overlapping loss coverage, so do not sum these counters as unique missing events or add them to source heartbeat totals. Memory-only observations reset on restart; reliable observations follow the retained receipt store. Loss-count sums saturate at the unsigned 64-bit maximum and set `saturated` when the sum cannot be represented.

### Event receiver binding {#event-receiver-binding}

Start the immediate receiver with the same logical ID advertised by its senders. The sender’s `--event-trusted-cert central.crt` must pin this receiver’s presented leaf key.

<!-- i18n:skip -->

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

### Event spool storage and recovery {#event-spool-storage-and-recovery}

Reliable event forwarding stores unacknowledged batches in an exclusive spool
directory. Never share that directory between processes or edit its files while
the owner is running. The 4 MiB encoded-payload limit remains active when the
total logical byte limit is disabled.

The configured limit and pending status describe logical bytes awaiting
acknowledgement. Physical disk use can be higher while acknowledged or evicted
files await cleanup, so monitor filesystem free space separately. Cleanup is
retried on startup and during later spool updates; retired records are not sent
again.

If storage cannot retain an event and its exact loss coverage, forwarding stops
instead of reporting successful delivery. A durability-uncertain error likewise
blocks forwarding and spool changes. Stop the affected node and reopen the same
directory to recover its last complete state. On ownership, corruption, or
recovery errors, preserve the entire directory, correct the reported cause, and
restart. For deliberate payload removal, stop and join the owner and use
[offline spool purge](cli-admin.md#offline-spool-purge), which preserves exact
loss accounting and a fresh destination block.

Before an upgrade that changes the event analysis policy fingerprint, drain
pending events-mode spool records with the prior version and its original
configuration. Stop new capture, allow outstanding batches to be acknowledged,
and verify the pending count reaches zero before stopping the old process.
Incompatible pending records intentionally block startup under the new policy;
the application does not silently discard or reinterpret them. If startup reports
a policy mismatch, preserve the directory and reopen it with the prior version
and configuration to finish delivery.

### Quick Status Check {#quick-status-check}

Check whether the service is running:

<!-- i18n:skip -->

```bash
systemctl is-active lippycat-processor
```

Check whether the processor is healthy:

<!-- i18n:skip -->

```bash
lc show status -P localhost:55555 --tls-ca ca.crt
```

Check which hunters are connected:

<!-- i18n:skip -->

```bash
lc list hunters -P localhost:55555 --tls-ca ca.crt
```

### Daily Health Check Script {#daily-health-check-script}

<!-- i18n:skip -->

```bash
#!/bin/bash
# daily-health-check.sh

echo "=== lippycat Health Check — $(date) ==="

# Service status
echo "1. Service Status:"
systemctl is-active lippycat-processor
systemctl is-active lippycat-hunter

# Resource usage
echo -e "\n2. Resource Usage:"
ps aux | grep "[l]c " | head -5

# Disk space for PCAP files
echo -e "\n3. PCAP Storage:"
df -h /var/capture/ 2>/dev/null || echo "PCAP directory not configured"

# Processor status (distributed deployments)
echo -e "\n4. Processor Status:"
lc show status -P localhost:55555 --tls-ca /etc/lippycat/certs/ca.crt 2>&1

# Recent errors in logs
echo -e "\n5. Recent Errors (last 24h):"
journalctl -u 'lippycat*' --since "24 hours ago" --priority=err --no-pager -q

echo -e "\n=== Health Check Complete ==="
```

### Monitoring Hunter Connections {#monitoring-hunter-connections}

If a connected hunter forwards no traffic, first verify that a complete policy has initialized selection, then inspect its enabled filters and exact target IDs. The default empty-filter policy is `deny` for every protocol. Provision applicable processor filters, or explicitly select `--no-filter-policy allow` for intentional broad capture within the configured BPF/protocol restrictions. An unsupported active selector is an error; a BPF restriction alone does not grant application-level selection. For capture startup failures, inspect the source, operation, and requested/effective snaplen before retrying the connection.

Watch the hunter count in real time:

<!-- i18n:skip -->

```bash
watch -n 5 'lc show status -P localhost:55555 --tls-ca ca.crt | \
  jq "{total: .total_hunters, healthy: .healthy_hunters}"'
```

Use this script to alert on missing hunters:

<!-- i18n:skip -->

```bash
#!/bin/bash
expected=3
actual=$(lc show status -P localhost:55555 --tls-ca ca.crt 2>/dev/null | \
  jq -r '.healthy_hunters')
if [ "$actual" -lt "$expected" ]; then
    echo "ALERT: Only $actual/$expected hunters connected"
    exit 1
fi
```

## Log Management {#log-management}

lippycat uses structured logging to stdout/stderr. When running under systemd, logs go to the journal.

### Viewing Logs {#viewing-logs}

Follow live logs:

<!-- i18n:skip -->

```bash
journalctl -u lippycat-processor -f
```

Show logs from the last hour:

<!-- i18n:skip -->

```bash
journalctl -u lippycat-processor --since "1 hour ago"
```

Show errors only:

<!-- i18n:skip -->

```bash
journalctl -u lippycat-processor --priority=err
```

Show logs from all lippycat services:

<!-- i18n:skip -->

```bash
journalctl -u 'lippycat*' --since today
```

### Log Rotation {#log-rotation}

If logging to files instead of the journal:

<!-- i18n:skip -->

```
# /etc/logrotate.d/lippycat
/var/log/lippycat/*.log {
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    create 644 root root
}
```

### Log Analysis {#log-analysis}

<!-- i18n:skip -->

```bash
#!/bin/bash
# Quick error summary from journal
echo "Error Summary (last 24h):"
journalctl -u 'lippycat*' --since "24 hours ago" --priority=err --no-pager | \
  awk '{for(i=5;i<=NF;i++) printf "%s ", $i; print ""}' | \
  sort | uniq -c | sort -nr | head -10
```

## Incident Response {#incident-response}

### High Memory Usage {#high-memory-usage}

**Severity**: Critical — may lead to OOM kill

1. Check current usage:

   <!-- i18n:skip -->

   ```bash
   ps aux | grep "[l]c "
   top -p $(pgrep -f "lc.*process")
   ```

2. Switch to memory-optimized mode:

   <!-- i18n:skip -->

   ```bash
   sudo systemctl stop lippycat-processor
   # Edit config: tcp_performance_mode: "memory"
   sudo systemctl start lippycat-processor
   ```

3. Emergency restart if memory exceeds limits:
   <!-- i18n:skip -->

   ```bash
   sudo systemctl restart lippycat-processor
   ```

### Service Down {#service-down}

1. Check status and recent logs:

   <!-- i18n:skip -->

   ```bash
   sudo systemctl status lippycat-processor
   journalctl -u lippycat-processor --lines=50
   ```

2. Attempt restart:

   <!-- i18n:skip -->

   ```bash
   sudo systemctl restart lippycat-processor
   sleep 5
   sudo systemctl status lippycat-processor
   ```

3. If restart fails, try minimal configuration:
   <!-- i18n:skip -->

   ```bash
   sudo systemctl stop lippycat-processor
   lc process --listen :55555 --insecure  # Minimal, no PCAP, no TLS
   ```

### Hunter Disconnections {#hunter-disconnections}

Hunters reconnect automatically with exponential backoff (see [Chapter 7: Resilience](../part3-distributed/hunt.md#resilience-and-flow-control)). If hunters stay disconnected:

1. Check hunter service status on the edge node:

   <!-- i18n:skip -->

   ```bash
   ssh edge-node systemctl status lippycat-hunter
   ```

2. Verify network connectivity:

   <!-- i18n:skip -->

   ```bash
   ssh edge-node nc -zv processor.internal 55555
   ```

3. Check for TLS certificate issues:
   <!-- i18n:skip -->

   ```bash
   journalctl -u lippycat-hunter --since "1 hour ago" | grep -i tls
   ```

### Diagnostic Data Collection {#diagnostic-data-collection}

<!-- i18n:skip -->

```bash
#!/bin/bash
# collect-diagnostics.sh
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
DIAG_DIR="/tmp/lippycat_diag_$TIMESTAMP"
mkdir -p "$DIAG_DIR"

echo "Collecting diagnostics..."

# System info
uname -a > "$DIAG_DIR/system.txt"
cat /etc/os-release >> "$DIAG_DIR/system.txt"

# Service status
systemctl status 'lippycat*' > "$DIAG_DIR/services.txt" 2>&1

# Process info
ps aux | grep "[l]c " > "$DIAG_DIR/processes.txt"
free -h > "$DIAG_DIR/memory.txt"
df -h > "$DIAG_DIR/disk.txt"

# Network
ip addr show > "$DIAG_DIR/interfaces.txt"
ss -tlnp | grep 55555 > "$DIAG_DIR/listeners.txt"

# Processor status (if running)
lc show status -P localhost:55555 --tls-ca /etc/lippycat/certs/ca.crt \
  > "$DIAG_DIR/processor_status.json" 2>&1
lc show topology -P localhost:55555 --tls-ca /etc/lippycat/certs/ca.crt \
  > "$DIAG_DIR/topology.json" 2>&1

# Recent logs
journalctl -u 'lippycat*' --since "2 hours ago" > "$DIAG_DIR/logs.txt"

# Configuration (sanitize if needed)
lc show config > "$DIAG_DIR/config.json" 2>&1

# Archive
tar -czf "/tmp/lippycat_diag_$TIMESTAMP.tar.gz" -C /tmp "lippycat_diag_$TIMESTAMP"
rm -rf "$DIAG_DIR"
echo "Saved: /tmp/lippycat_diag_$TIMESTAMP.tar.gz"
```

## Maintenance {#maintenance}

### PCAP Storage Management {#pcap-storage-management}

PCAP files accumulate quickly in production. Set up automated cleanup:

<!-- i18n:skip -->

```bash
#!/bin/bash
# pcap-cleanup.sh — run from cron
PCAP_DIR="/var/capture"
RETENTION_DAYS=30

# Remove old PCAP files
find "$PCAP_DIR" -name "*.pcap" -mtime +$RETENTION_DAYS -delete
find "$PCAP_DIR" -name "*.pcap.gz" -mtime +$RETENTION_DAYS -delete

# Remove empty directories
find "$PCAP_DIR" -type d -empty -delete

# Report disk usage
echo "PCAP storage: $(du -sh "$PCAP_DIR" | cut -f1)"
```

Add to cron:

<!-- i18n:skip -->

```bash
# Daily PCAP cleanup at 3 AM
0 3 * * * /opt/scripts/pcap-cleanup.sh >> /var/log/pcap-cleanup.log 2>&1
```

### Capacity Planning {#capacity-planning}

#### Estimating Disk Usage {#estimating-disk-usage}

| Traffic Type                   | Approximate Rate                     |
| ------------------------------ | ------------------------------------ |
| VoIP (per-call PCAP)           | ~1 GB per 1,000 calls                |
| General capture (unified PCAP) | Depends on link speed and BPF filter |
| Auto-rotating PCAP             | Bounded by `--auto-rotate-max-size`  |

#### Estimating Processor Resources {#estimating-processor-resources}

| Metric                     | Rule of Thumb |
| -------------------------- | ------------- |
| Memory per hunter          | ~5-10 MB      |
| Memory per TUI subscriber  | ~2-5 MB       |
| Max hunters (default)      | 100           |
| Packets per hunter at peak | ~10,000/sec   |

Scale horizontally with multiple processors if one can't handle the load (see [Chapter 6: Multi-Processor Topology](../part3-distributed/architecture.md#multi-processor)).

### Security Review Checklist {#security-review-checklist}

Run monthly:

- [ ] Binary has minimal capabilities (`getcap /usr/local/bin/lc`)
- [ ] Config file has restrictive permissions (`ls -la /etc/lippycat/config.yaml`)
- [ ] TLS certificates are not expired (`openssl x509 -enddate -noout -in cert.crt`)
- [ ] `LIPPYCAT_PRODUCTION=true` is set (blocks `--insecure`)
- [ ] No unauthorized hunters connected (`lc list hunters -P ...`)
- [ ] PCAP directories have appropriate permissions
- [ ] Firewall rules restrict port 55555 to authorized hosts

### Upgrading {#upgrading}

1. Download or build the new version
2. Stop the service: `sudo systemctl stop lippycat-processor`
3. Replace the binary: `sudo cp lc /usr/local/bin/`
4. Restore capabilities: `sudo setcap cap_net_raw,cap_net_admin=eip /usr/local/bin/lc`
5. Start the service: `sudo systemctl start lippycat-processor`
6. Verify: `lc show status -P localhost:55555 --tls-ca ca.crt`

Hunters will reconnect automatically after the processor restarts.

## Escalation Levels {#escalation-levels}

| Level               | Trigger                                       | Action                                    |
| ------------------- | --------------------------------------------- | ----------------------------------------- |
| **1 — Automatic**   | Service restarts on its own                   | Monitor for patterns                      |
| **2 — Operator**    | Service fails to restart, resource exhaustion | Follow incident response procedures above |
| **3 — Engineering** | Persistent failures, unknown errors           | Collect diagnostics and escalate          |
