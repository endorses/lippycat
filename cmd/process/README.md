# Process Command - Processor Node Operation

The `process` command runs lippycat as a processor node - a central aggregation point that receives packets from multiple hunter nodes, performs protocol analysis, and provides monitoring interfaces.

## Overview

Processors are the central hub in lippycat's distributed architecture. They:

- Receive packets from multiple hunter nodes via gRPC
- Perform centralized protocol detection and analysis
- Distribute filters to connected hunters
- Write captured traffic to PCAP files
- Provide monitoring APIs for TUI clients
- Optionally forward filtered traffic to upstream processors (hierarchical mode)

## Basic Usage

```bash
# Start processor on default port
lc process --listen :55555

# Processor with TLS (TLS enabled by default)
lc process --listen 0.0.0.0:55555 \
  --tls-cert /etc/lippycat/certs/server.crt \
  --tls-key /etc/lippycat/certs/server.key

# Hierarchical mode (forward to upstream processor)
lc process --listen :55555 --processor parent-processor:55555

# With PCAP writing
lc process --listen :55555 --write-file /var/capture/packets.pcap

# With Zeek-compatible structured protocol logs
lc process --listen :55555 --log-dir /var/log/lippycat
```

## Structured Protocol Logs

Set `--log-dir` to write `conn.log`, `dns.log`, `ssl.log`, `http.log`,
`smtp.log`, `files.log`, and `radius.log`. Logging is disabled by default; TSV is the default
encoding. Select streams and JSONL output when needed:

```bash
lc process --listen :55555 \
  --log-dir /var/log/lippycat \
  --log-format json \
  --log-streams conn,dns,ssl
```

In hierarchical deployments, the default `--log-emit-stage terminal` writes only
on the final processor, avoiding duplicate records. `all` writes at every enabled
stage and `none` suppresses emission. Log queues are bounded and do not block
packet processing; drop warnings mean the output is incomplete.

See [Structured Protocol Logs](../../docs/STRUCTURED_LOGS.md) for all flags,
schemas, rotation hooks, completeness semantics, SIEM examples, and privacy
guidance.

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
required packet evidence is available and are bounded by capture-time retention
and global/per-scope state caps. See the
[network observation guide](../../docs/manual/src/part5-advanced/structured-protocol-logs.md#network-observations)
for evidence, privacy, configuration, and old-peer behavior.

## Command Flags

### Required Flags

- `-l, --listen` - Listen address for hunter connections (default: `:55555`)

### Processor Configuration

- `-I, --id` - Unique processor identifier (default: hostname)
- `-P, --processor` - Upstream processor address for hierarchical mode (host:port)
- `--processors` - Ordered upstream addresses (comma-separated; one active connection)
- `--processor-attempt-timeout` - Connection setup deadline (default: `10s`)
- `--processor-reconnect-attempts` - Active upstream retry count (default: `1`; `0` advances immediately)
- `-m, --max-hunters` - Maximum concurrent hunter connections (default: 100, 0 = unlimited)
- `--max-subscribers` - Maximum TUI/monitoring subscribers (default: 100, 0 = unlimited)
- `--event-allow-sensitive-fields` - Allow subscribers to request sensitive HTTP, SMTP, DHCP, inventory, and file fields (default: false)
- `--event-allow-file-metadata` - Allow subscribers to request file metadata, never file content (default: false)
- `-s, --stats` - Display statistics (default: true)
- `--event-ingress-profile` - Event acknowledgement profile: `memory-only` (default) or `reliable`
- `--event-ingress-destination-id` - Local logical receiver identity (required for reliable ingress)
- `--event-ingress-wal-dir` - Recoverable ingress WAL directory (required for `reliable`)
- `--event-ingress-wal-max-bytes` - Ingress WAL size limit (default: 1 GiB)
- `--event-ingress-max-batch-bytes` - Maximum accepted event batch (default and minimum: 4 MiB; may be raised)

### PCAP File Writing

Processors can write received packets to PCAP files in three independent modes:

#### Unified PCAP Writing

Write all packets to a single continuous file:

- `-w, --write-file` - Write all received packets to one PCAP file

```bash
lc process --listen :55555 --write-file /var/capture/packets.pcap
```

**Use Cases:** Compliance/audit trails, forensic analysis, traffic replay, long-term storage.

#### Per-Call PCAP Writing (VoIP)

Write separate SIP and RTP PCAP files for each VoIP call:

- `--per-call-pcap` - Enable per-call PCAP writing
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
Set a Go duration such as `30s` with `processor.voip.sip_diversion_window`
or `LIPPYCAT_PROCESSOR_VOIP_SIP_DIVERSION_WINDOW`.

Other final INVITE failures terminate the attempt. During per-call PCAP grace,
the capture can retain retransmissions of the exact final response and its
matching negative ACK. The failed call releases media ownership immediately.
Older peers without transaction evidence use ordinary failure finalization.

After `401`, `407`, or `422`, an invalid same-CSeq retry and SIP linked to
that retry can qualify for X2 signaling through current, independent task
authorization within the original retry window. This leaves the call deadline,
per-call PCAP, and media ownership unchanged.

After the last BYE, an exact answer on an already pending fork can reopen the
same call before trailing-media grace expires. A matched `401` or `407` to a
BYE permits a new-branch retry at the next CSeq within the same grace.

After a call has finalized, reuse of its Call-ID starts a new generation only with a distinct INVITE transaction. Media waits for an answered INVITE and a newly advertised SDP port. Reused prior-generation SDP ports, observed RTP port pairs, and observed SSRCs are conservatively rejected, even when legitimate. Post-restart ACK/BYE requires matching dialog tags. These rejections are counted in processor SIP retry telemetry. The writer idle timeout preserves the per-call PCAP through an active continuation window.

The processor status API and heartbeat expose cumulative `sip_retry` counters for retries seen, recovered calls, retry-window expiries, rejected attempts, and rejected media. These counters have fixed cardinality and reset when the processor restarts.

```bash
lc process --listen :55555 \
  --per-call-pcap \
  --per-call-pcap-dir /var/capture/calls \
  --per-call-pcap-pattern "{timestamp}_{callid}.pcap"
```

**Output:** Creates `{pattern}_sip.pcap` and `{pattern}_rtp.pcap` for each call:

```
20250123_143022_abc123_sip.pcap   # SIP signaling
20250123_143022_abc123_rtp.pcap   # RTP media
```

**Pattern Placeholders:**

- `{callid}` - SIP Call-ID
- `{from}` - SIP From user
- `{to}` - SIP To user
- `{timestamp}` - Call start time (YYYYMMDD_HHMMSS)

**Use Cases:** VoIP call recording, per-call analysis, selective archival, call quality analysis.

#### Auto-Rotating PCAP Writing (Non-VoIP)

Write non-VoIP packets to auto-rotating files based on activity:

- `--auto-rotate-pcap` - Enable auto-rotating PCAP writing
- `--auto-rotate-pcap-dir` - Output directory (default: `./auto-rotate-pcaps`)
- `--auto-rotate-pcap-pattern` - Filename pattern (default: `{timestamp}.pcap`)
- `--auto-rotate-idle-timeout` - Close file after idle time (default: `30s`)
- `--auto-rotate-max-size` - Max file size before rotation (default: `100M`)

```bash
lc process --listen :55555 \
  --auto-rotate-pcap \
  --auto-rotate-pcap-dir /var/capture/bursts \
  --auto-rotate-idle-timeout 30s \
  --auto-rotate-max-size 100M
```

**Output:** Creates timestamped files for traffic bursts:

```
20250123_143022.pcap   # First burst
20250123_144530.pcap   # Next burst after 30s idle
```

**Rotation Triggers:**

- **Idle timeout:** Close file after N seconds of inactivity (default: 30s)
- **File size:** Rotate when file reaches size limit (default: 100MB)
- **Duration:** Rotate after maximum file duration (1 hour)
- **Minimum duration:** Keep file open for at least 10 seconds (prevents tiny files)

**Use Cases:** Network traffic bursts, session-based capture, automatic segmentation, bandwidth monitoring.

**Note:** All three modes are independent. You can enable unified (`-w`), per-call (`--per-call-pcap`), and auto-rotate (`--auto-rotate-pcap`) simultaneously. VoIP packets are routed to per-call writer; non-VoIP packets go to auto-rotate writer.

#### Command Hooks

Execute custom commands when PCAP files are written or VoIP calls complete:

- `--pcap-command` - Command to execute when any PCAP file is closed
- `--voip-command` - Command to execute when a VoIP call completes
- `--command-timeout` - Timeout for command execution (default: `30s`)
- `--command-concurrency` - Maximum concurrent command executions (default: `10`)

```bash
# Execute script when PCAP files are written
lc process --listen :55555 \
  --per-call-pcap \
  --pcap-command 'echo "%pcap%" >> /var/log/pcap-files.log'

# Execute script when VoIP calls complete
lc process --listen :55555 \
  --per-call-pcap \
  --voip-command '/opt/scripts/process-call.sh %callid% %dirname%'

# Both hooks with custom timeout
lc process --listen :55555 \
  --per-call-pcap \
  --pcap-command 'gzip %pcap%' \
  --voip-command 'notify.sh %callid% %caller% %called%' \
  --command-timeout 60s
```

**PCAP Command Placeholders:**

| Placeholder | Description                |
| ----------- | -------------------------- |
| `%pcap%`    | Full path to the PCAP file |

**VoIP Command Placeholders:**

| Placeholder  | Description                                |
| ------------ | ------------------------------------------ |
| `%callid%`   | SIP Call-ID                                |
| `%dirname%`  | Directory containing the call's PCAP files |
| `%caller%`   | Caller (From user)                         |
| `%called%`   | Called party (To user)                     |
| `%calldate%` | Call start time (RFC3339 format)           |

**Execution Details:**

- Commands execute asynchronously (don't block packet processing)
- Commands run via shell (`sh -c`)
- Failed commands are logged but don't affect processing
- Timed-out commands are killed after `--command-timeout`
- Concurrency is limited by `--command-concurrency`

**Use Cases:**

- Compress PCAP files after writing: `gzip %pcap%`
- Upload to cloud storage: `aws s3 cp %pcap% s3://bucket/`
- Send notifications: `curl -X POST -d "call=%callid%" webhook.example.com`
- Archive completed calls: `tar -czf %dirname%.tar.gz %dirname%`
- Trigger analysis pipelines: `analyze-voip.sh %callid% %caller% %called%`

#### DNS Tunneling Command Hook

Execute custom commands when DNS tunneling is detected:

- `--tunneling-command` - Command to execute when DNS tunneling is detected
- `--tunneling-threshold` - DNS tunneling score threshold for triggering command (0.0-1.0, default: `0.7`)
- `--tunneling-debounce` - Minimum time between alerts per domain (default: `5m`)

```bash
# Alert on DNS tunneling detection
lc process --listen :55555 \
  --tunneling-command 'echo "ALERT: %domain% score=%score%" >> /var/log/tunneling.log' \
  --tunneling-threshold 0.7 \
  --tunneling-debounce 5m

# Send to SIEM
lc process --listen :55555 \
  --tunneling-command 'curl -X POST https://siem.example.com/alert \
    -d "domain=%domain%&score=%score%&entropy=%entropy%&queries=%queries%&srcips=%srcips%&hunter=%hunter%&time=%timestamp%"' \
  --tunneling-threshold 0.8 \
  --tunneling-debounce 10m

# Combined with PCAP and VoIP commands
lc process --listen :55555 \
  --per-call-pcap \
  --pcap-command 'gzip %pcap%' \
  --voip-command 'notify-voip.sh %callid%' \
  --tunneling-command 'notify-tunneling.sh %domain% %score%'
```

**Tunneling Command Placeholders:**

| Placeholder   | Description                        | Example                     |
| ------------- | ---------------------------------- | --------------------------- |
| `%domain%`    | Suspicious domain (or parent)      | `evil.example.com`          |
| `%score%`     | Tunneling score (0.0-1.0)          | `0.85`                      |
| `%entropy%`   | Entropy score                      | `4.20`                      |
| `%queries%`   | Query count observed               | `1523`                      |
| `%srcips%`    | Source IPs (comma-separated)       | `192.168.1.10,192.168.1.20` |
| `%hunter%`    | Hunter ID (distributed) or "local" | `hunter-01`                 |
| `%timestamp%` | Detection time (RFC3339)           | `2025-01-11T14:30:22Z`      |

**Alerting Behavior:**

- Alerts trigger when a domain's tunneling score crosses the threshold
- Debounce prevents alert fatigue (same domain won't alert again until debounce expires)
- Source IP evidence stays within its observation scope; independent hunters do not merge overlapping private-address findings
- Commands execute asynchronously (don't block packet processing)

### Protocol Detection

- `-d, --enable-detection` - Enable centralized protocol detection (default: true)

When enabled, the processor performs protocol detection on received packets to identify:

- HTTP
- DNS
- TLS/SSL
- MySQL
- PostgreSQL
- VoIP (SIP/RTP)
- VPN protocols

Detection results are available via the monitoring API and TUI.

### Filter Management

- `-f, --filter-file` - Managed filter store path; defaults to `~/.config/lippycat/filters.yaml` in YAML mode or `filters.enc` in encrypted mode.
- `--filter-store-mode=auto|yaml|encrypted` - `auto` uses YAML when LI is disabled and encrypted storage when LI is enabled. LI rejects explicit YAML mode.
- `--filter-store-key-file` and `--filter-store-key-id` - Active raw 32-byte key file and its ID, required for encrypted storage.
- `--filter-store-read-key=id=path` - Prior read key, repeatable up to four times. Key IDs must be unique.

Settings live under `processor.filter_store.{mode,key_file,key_id,read_keys}`;
`processor.filter_file` remains the path override. Precedence is CLI, environment,
YAML, then defaults. Environment names are `LIPPYCAT_PROCESSOR_FILTER_FILE` and
`LIPPYCAT_PROCESSOR_FILTER_STORE_{MODE,KEY_FILE,KEY_ID,READ_KEYS}`. `READ_KEYS`
accepts one CSV record of `id=path` entries; quote entries containing commas.
YAML `read_keys` is a list. Explicit empty values clear lower-priority settings;
an empty path/mode selects runtime defaults and an empty read-key list clears prior keys.

Encrypted startup requires an existing initialized store. With the node stopped,
use `lc migrate filter-store --init` or explicitly migrate an existing YAML file;
startup never converts plaintext automatically. Keys are rejected in YAML mode.
Filters are distributed to connected hunters only after the store loads successfully.

**Filter File Format:**

```yaml
filters:
  - id: "filter-001"
    type: "sipuser"
    pattern: "alicent@example.com"
    action: "forward"
    enabled: true

  - id: "filter-002"
    type: "sipuser"
    pattern: "robb@example.com"
    action: "forward"
    enabled: true

  - id: "filter-003"
    type: "ip"
    pattern: "192.168.1.0/24"
    action: "forward"
    enabled: false
```

**Filter Types:**

- `sipuser` - Match SIP user (From, To, P-Asserted-Identity headers)
- `callid` - Match SIP Call-ID
- `ip` - Match IP address or CIDR range

**Wildcard Pattern Matching (sipuser filters):**

| Pattern   | Type     | Description                              |
| --------- | -------- | ---------------------------------------- |
| `alice`   | Contains | Substring match (backward compatible)    |
| `*456789` | Suffix   | Matches any prefix + `456789`            |
| `alice*`  | Prefix   | Matches `alice` + any suffix             |
| `*alice*` | Contains | Explicit contains (same as no wildcards) |
| `\*alice` | Literal  | Escaped `*` treated as literal character |

**Wildcard Examples:**

```yaml
filters:
  # Match calls ending in phone number suffix (handles E.164, 00-prefix, tech prefixes)
  # Matches: +49123456789, 0049123456789, *31#+49123456789
  - id: "phone-suffix"
    type: "sipuser"
    pattern: "*456789"
    enabled: true

  # Match usernames starting with "admin"
  # Matches: admin, admin@example.com, administrator
  - id: "admin-prefix"
    type: "sipuser"
    pattern: "admin*"
    enabled: true

  # Match literal asterisk (tech prefix)
  - id: "tech-prefix"
    type: "sipuser"
    pattern: "\\*31#"
    enabled: true
```

**Management:**
Filters can be managed via:

1. Direct YAML file editing (requires processor restart)
2. gRPC management API (future)
3. TUI interface (future)

Hunters automatically receive filter updates via the filter subscription mechanism.

### TLS/Security (TLS enabled by default)

- `--tls-cert` - Path to server TLS certificate (required for TLS)
- `--tls-key` - Path to server TLS key (required for TLS)
- `--tls-ca` - Path to CA certificate for client verification (mutual TLS)
- `--tls-client-auth` - Require client certificate authentication (mutual TLS)
- `--insecure` - Disable TLS encryption (must be explicitly set, NOT RECOMMENDED)

## Security

### LI delivery encoding

LI-enabled commands accept `--li-delivery-timestamp-format legacy-12|etsi-8`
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
verify ADMF client certificates. The processor fails startup if any of these X1
settings is missing or invalid.

See [Lawful Interception](../../docs/manual/src/part5-advanced/lawful-interception.md)
for the complete deployment configuration.

Optional SIP call-leg grouping is configured under `processor.li.correlation` in YAML.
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
`LIPPYCAT_PROCESSOR_LI_CORRELATION_*`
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

Processor transport switches use `--insecure`, `LIPPYCAT_PROCESSOR_INSECURE`, or YAML `processor.insecure`, and `--tls-client-auth`, `LIPPYCAT_PROCESSOR_TLS_CLIENT_AUTH`, or `processor.tls.client_auth`. Explicit flags, including `=false`, override the documented environment variable, then YAML, then the default `false`. Values must be full `true` or `false`, case-insensitively without whitespace; YAML booleans are also accepted. The root YAML `insecure` key is a fallback only when `processor.insecure` is absent; opposite valid file values are rejected even with a higher-priority override. See [transport security settings](../../docs/SECURITY.md#transport-security-settings) for validation and compatibility details.

### Production Mode Enforcement

Set `LIPPYCAT_PRODUCTION=true` to block the `--insecure` flag and require mutual authentication. The environment variable accepts `true` or `false` case-insensitively after trimming whitespace. Unset, empty, or whitespace-only values disable production mode; any other nonempty value stops startup without printing that value:

```bash
export LIPPYCAT_PRODUCTION=true

# ERROR: --insecure not allowed in production mode
lc process --listen :55555 --insecure

# ERROR: requires --tls-client-auth in production mode
lc process --listen :55555 \
  --tls-cert server.crt \
  --tls-key server.key

# OK: TLS with mutual authentication
lc process --listen :55555 \
  --tls-cert server.crt \
  --tls-key server.key \
  --tls-ca ca.crt \
  --tls-client-auth
```

### TLS Configuration

TLS is enabled by default. Processors support three security modes:

**1. Server TLS (One-Way Authentication)**

Hunters verify processor's certificate (default when cert/key provided):

```bash
lc process --listen :55555 \
  --tls-cert /etc/lippycat/certs/server.crt \
  --tls-key /etc/lippycat/certs/server.key
```

**2. Mutual TLS (Two-Way Authentication) ⭐ Recommended**

Both processor and hunters verify each other:

```bash
lc process --listen :55555 \
  --tls-cert /etc/lippycat/certs/server.crt \
  --tls-key /etc/lippycat/certs/server.key \
  --tls-ca /etc/lippycat/certs/ca.crt \
  --tls-client-auth
```

This prevents unauthorized hunters from connecting.

**3. No TLS (Insecure) ⚠️**

Only for testing on trusted networks. Must explicitly disable TLS:

```bash
lc process --listen :55555 --insecure
```

**Security Warning:** Displays prominent banner when TLS is disabled.

See [docs/SECURITY.md](../../docs/SECURITY.md#tls-transport-encryption) for complete TLS setup and certificate management.

## Hierarchical Mode

Processors accept packet-mode and event-mode producers concurrently. Packet
mode remains processor-authoritative: the processor receives raw packets and
can write PCAP, populate packet views, inject a virtual interface, and perform
canonical analysis. Event mode is edge-authoritative: the processor receives
already-normalized metadata, never raw packet bytes or file content, and must
not derive a second canonical event stream for that producer session.

In packet mode, monitoring clients derive their Events view from received
packets. In event mode, a configured upstream destination or connected event
monitor enables analysis of received packets; monitors receive only events.
An explicit local structured-log output can also require analysis. Monitoring
batches identify where analysis occurs to avoid duplicate client-derived events.
With no packet output or event analysis output, received batches update counters
without further processing. Configured local PCAP, LI, key-log, and
virtual-interface outputs remain active.

An event-mode producer negotiates the event API, event kinds, analysis profile,
enrichment, and resource bounds during registration. An insufficient profile
is rejected. Compatibility fallback to packet mode occurs only when the
producer explicitly enables it; otherwise failure is closed and visible.
Mixed deployments are supported: older nodes continue using packet mode while
new event-capable nodes opt in independently.

Packet-mode peers negotiate `packet_stream_registration_version` independently for direct and relayed packet streams. With version 1, the processor checks the immediate peer’s generation before returning readiness. A stale opening request receives `Aborted` and must reconnect. The [failover guide](../../docs/manual/src/part3-distributed/processor-failover.md) describes older-peer behavior.

With `event_stream_registration_version` set to `1`, each ordinary event stream presents the generation issued at registration. The sender waits for confirmation before offering a retained batch. When a registration is replaced, an old stream or a delayed `Open` can return `ABORTED`. The sender retries under a fresh registration. With version `0`, an updated receiver binds the stream to the registration current when `Open` arrives. A delayed legacy request can therefore bind to a replacement with the same peer and profile.

With an empty `processor.relay_origins` map, registered event relays can forward ordinary events from other sources. Once the map has entries, a relay may forward its own events and events from the origins listed for it. Several relays may carry the same source and producer session concurrently. `ReportEventLosses` requires explicit delegation for another source. Authenticated raw packet relays require explicit delegation for each packet origin.

Event producers and processor relays negotiate `loss_report_version: 1` during registration. This enables `ReportEventLosses` to carry an immutable original loss-only batch while `PAUSE` blocks ordinary event sending, even with earlier payload retained. Its receipt acknowledges only that report: it advances no ordinary batch/event frontier or cumulative ACK and removes no sender spool record. The original carrier remains pending and is sent unchanged in ordinary order after `RESUME`; only an ordinary cumulative ACK retires it. Reports do not release data admission or reset its `SLOW` timer. Peers selecting version `0` retain ordered loss delivery and provide no independent loss progress through `PAUSE`.

Reliable ingress uses the configured processor event WAL and acknowledges only
recoverable admission. Memory-only ingress acknowledges queue admission and can
lose acknowledged work on processor crash. Event delivery is at-least-once to
ingress, with identity-based deduplication; later sink drops remain separately
observable. TLS/mTLS, authorization, default-deny sensitive-field projection,
WAL access controls, encryption at rest, and retention limits are still
required because normalized metadata remains sensitive.

Each report is bound to the current hunter or relay registration generation and the original source, producer session, batch sequence and SHA-256 digest. A relay must be authorized for the reported origin. Reconnect reoffers retained carriers under the new registration generation; exact duplicate carriers are counted once at the receiver. Memory-only receipts are volatile, while reliable receipts survive receiver restart in the loss-receipt sidecar. Neither receipt guarantees downstream analysis or end-to-end delivery.

Reliable report receipts live under `--event-ingress-wal-dir` in the versioned `loss-receipts` sidecar. The ordinary ingress WAL and receipt sidecar share `--event-ingress-wal-max-bytes`; memory-only receipt tracking also uses this configured byte bound. Receipt storage retains deduplication evidence instead of evicting entries when full, and refuses new reports at the limit. Temporary replacement workspace is outside this bound, so monitor filesystem space separately. A durability-uncertain commit blocks further report mutation and ordinary ingress until the same storage is reopened for recovery.

If an ordinary event append fails, the processor truncates the WAL to its previous size and syncs it before allowing a retry. If rollback also fails, ordinary batches and loss reports receive no acknowledgements. Preserve the directory and restart with the same destination. Recovery syncs the WAL, replays complete records and removes a torn final record before admission resumes.

Legacy unbound receivers record sparse loss custody with storage version `2`. Bound receivers keep checkpoint version `3` and retain sparse custody version `2` inside that ownership envelope. Deleting the loss-receipt sidecar or changing a version is not a downgrade procedure. Upgrade receiving processors before hunters and processor relays, and preserve the entire ingress directory for recovery with a compatible binary.

`ProcessorStats.event_loss_reports` exposes `version`, `durable`, `unique_reports`, per-kind loss counts, `retained_reports`, `retained_bytes`, `max_bytes`, `uncertain` and `saturated`. Queue losses combine dispatch and buffer reports; transport losses include reconnect reports. These are receiver observations of distinct immutable carriers, separate from hunter heartbeat snapshots and successful payload delivery. Different carriers can contain overlapping loss coverage, so do not sum these counters as unique missing events or add them to source heartbeat totals. Memory-only observations reset on restart; reliable observations follow the retained receipt store. Loss-count sums saturate at the unsigned 64-bit maximum and set `saturated` when the sum cannot be represented.

Processors can forward filtered traffic to upstream processors for multi-tier aggregation:

```
     Hunters         Edge          Regional       Central
┌──────────┐      ┌──────┐      ┌──────┐      ┌──────┐
│ Hunter 1 │─────→│      │      │      │      │      │
└──────────┘      │ Edge │─────→│ Rgnl │─────→│ Ctrl │
┌──────────┐      │ Proc │      │ Proc │      │ Proc │
│ Hunter 2 │─────→│      │      │      │      │      │
└──────────┘      └──────┘      └──────┘      └──────┘
```

**Edge Processor:**

```bash
lc process --listen :55555 \
  --id edge-01 \
  --processor regional-processor:55555 \
  --forward-mode events \
  --event-delivery-profile reliable \
  --event-spool-dir /var/lib/lippycat/event-spool \
  --event-destination-id regional-events --event-trusted-cert regional.crt \
  --tls-cert node.crt --tls-key node.key --tls-ca ca.crt \
  --max-hunters 50
```

`--forward-mode packets` remains the compatibility default. Event mode keeps
the originating node, producer session, and event sequence across the next hop
and uses a per-producer durable spool before forwarding. Bound event modes reject
packet fallback; only unbound `memory-only` compatibility mode may explicitly
permit it. Bound retention with
`--event-spool-max-bytes`, `--event-spool-max-age`, and
`--event-spool-exhaustion-policy`.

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

Processor upstream settings use `processor.events.destination_id` and `processor.events.trusted_cert`, or `LIPPYCAT_PROCESSOR_EVENTS_DESTINATION_ID` and `LIPPYCAT_PROCESSOR_EVENTS_TRUSTED_CERT`. The local receiver uses `processor.events.ingress.destination_id` or `LIPPYCAT_PROCESSOR_EVENTS_INGRESS_DESTINATION_ID`.

Explicit flags override the documented environment variables, then YAML, then defaults. Both sender binding settings default to empty and must be supplied together; receiver identity also defaults to empty.

### Operating the reliable upstream event spool

Each encoded spool record payload is limited to 4 MiB, including inherited
loss reports, even when `--event-spool-max-bytes=0` makes total logical storage
unlimited. The receiving processor's `--event-ingress-max-batch-bytes` must be
at least 4 MiB. Raising that receiver validation limit does not raise the
sender's fixed record limit or gRPC's 10 MiB receive ceiling.
`--event-queue-size` must also be at least the largest incoming batch's event
count (up to 4,096); ingress rejects an impossible whole-batch admission before
writing or ACKing it, and startup reports the required size for an older WAL.

Oversized events are rejected before publication and their exact sequence
coverage is retained durably. Coverage that cannot accompany a normal event is
sent in bounded loss-only batches; it is never truncated. Fragmented pending
coverage is capped at 65,536 normalized ranges or count-only reports and 16 MiB
of encoded statistics. If the spool cannot persist an event or its exact loss
coverage, forwarding stops explicitly until durable carriers can drain.

Immutable record files are tracked by a versioned manifest checkpoint and a
checksummed mutation journal. Those metadata files, not every record present in
the directory, define the logical pending set. Startup replays complete journal
transactions, ignores only an incomplete final append, and fails without
deleting evidence on corruption, missing records, unsafe paths, ambiguous
legacy state, or unsupported formats.

The upstream event spool root is owned exclusively by one process. Its versioned `destination-access.json` checkpoint binds the logical receiver, pinned authority and destination-access state across all producer sessions, including after child spools retire. The root and hashed node directories must belong to the effective user and have protected permissions such as `0700` or `0750`. Stop its owner before changing permissions or upgrading; keep the original binding when reopening it.

The reserved `!destination-access-format/!owner/manifest.json` guard makes older routers refuse startup before opening producer spools. Do not edit or delete the guard or checkpoint. Missing authority files in an initialized root, or incomplete bootstrap, stop startup; preserve or quarantine the complete directory unchanged for explicit recovery. Legacy child metadata is checked without mutation before recovery, and any persisted child block is inherited by the shared destination owner before routes start.

A destination block covers existing and new producer sessions: ordinary event admission and payload sending stop, while retained custody, valid receipts and bounded expiry/loss handling remain intact. Work admitted before the block may finish. Omitting settings or retiring a child spool does not clear a persisted block.

For `lc process`, use `--event-destination-access enabled|blocked`, `processor.events.destination_access`, or `LIPPYCAT_PROCESSOR_EVENTS_DESTINATION_ACCESS`. Explicit use requires a configured event upstream, its logical destination and pinned authority, and a persistent event spool root; ineffective modes are rejected. The omitted default is `enabled`, which never clears a saved block.

An explicit `blocked` request takes effect before child routes start. An explicit `enabled` request can clear only the saved startup block, after verified TLS, the matching logical receiver and pinned authority, and an accepted event Open. This request applies once per router construction; it cannot automatically clear a later rejection or repeated block.

Only `Unauthenticated` or `PermissionDenied` returned by that same event stream after its destination headers and TLS binding have been verified cause a persisted block with the bounded reason `authentication_rejected` or `permission_denied`. The rejected channel is retired. Pre-header failures, status errors from other operations, network or TLS failures, and binding mismatches do not prove destination revocation.

These controls apply to processor and tap upstream events. Hunters also support [event and reliable raw-packet destination access](../hunt/README.md#raw-packet-destination-access). To deliberately remove retained upstream event payload, stop and join the processor, then use [`lc rm event-spool --upstream-root`](../rm/README.md#event-spool) with the original destination binding. It acquires the root and all children, commits a fresh shared block and exact child losses before deletion, and preserves identities, history and pending loss reports. Child transactions are separate; a partial failure leaves the root blocked for retry. Direct child purge is refused.

A sync failure that leaves
durability uncertain blocks sends, mutations, and cleanup; stop the processor
and reopen the same directory to resolve the visible complete state. Do not
clear the directory or reuse the affected sequence. Startup errors identify
the failed path or operation; preserve the directory as a unit for diagnosis.

`--event-spool-max-bytes` limits logical bytes referenced by the active set.
Physical disk use may be higher when acknowledged or evicted records and
temporary files await retryable cleanup. These orphans are not pending events;
startup and later safe mutations retry their removal. Monitor filesystem space
separately from the logical limit.

**Regional Processor:**

```bash
lc process --listen :55555 \
  --id regional-west \
  --processor central-processor:55555 \
  --max-hunters 10  # Receives from edge processors
```

**Central Processor:**

```bash
lc process --listen :55555 \
  --id central \
  --write-file /var/capture/all-traffic.pcap \
  --max-hunters 5
```

**Use Cases:**

- Geographic distribution
- Network segmentation
- Gradual aggregation with filtering
- Fault isolation

See [docs/DISTRIBUTED_MODE.md](../../docs/DISTRIBUTED_MODE.md#hierarchical-mode) for complete hierarchical setup.

### Upstream failover

Use `--processors upstream-a:55555,upstream-b:55555` instead of the scalar
`--processor` to configure ordered alternatives. The first successful connection
stays active until it fails; recovery of an earlier candidate does not trigger
failback. Attempt timeout, reconnect count, and endpoint backoff use the same
[selection settings as hunters](../hunt/README.md#processor-failover).

```yaml
processor:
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
`processor.upstream_addr` aliases remain supported individually.

Upstream selection supports both forwarding modes. Authenticated raw relay v1
preserves original hunter identities and requires explicit mutual-TLS origin
delegation. Optional reliable central-scope delivery retains records at the source
until the common destination signs durable acceptance. Independent upstreams keep
separate analysis and deduplication state.

Reliable file hunters independently negotiate exact file provenance with every relay and the receiving processor. Original packet-view support alone is insufficient; older peers refuse readiness while retained custody stays intact. File argument, section, interface and record identity, original lengths, exact timestamps and explicit missing-time markers travel with the represented bytes. Authenticated source sessions own separate replay clocks and joined parser, call and output lifetimes across reconnects; they share existing aggregate resource limits. File observations remain historical and cannot renew authorization or shared logical LI evidence. An authenticated source retirement request, rather than a transport disconnect, ends the receiver’s file lifetime; the receiver signs completion after accepted output joins. Local tap keeps the equivalent native path without a loopback transport; its existing external-upstream restriction remains.

Compatible remote monitors negotiate the file profile and retain physical file facts alongside the displayed analysis time. Replayed file progress cannot expire live monitoring state. Classic-PCAP exports preserve representable physical originals and truncation lengths; missing physical timestamps, representative derived products and dates outside that format’s range fail explicitly instead of becoming apparently original packets. Packet-view recipes preserve the physical bytes while selecting the decoded analysis view. Legacy packets keep their existing interpretation.

See [processor failover and reliable packets](../../docs/PROCESSOR_FAILOVER.md) for
upgrade order, `relay_origins`, signed shared policy, reliable receiver configuration,
offline store provisioning, encryption and the exact delivery limits.

## Configuration File

All flags can be specified in `~/.config/lippycat/config.yaml`:

```yaml
processor:
  listen_addr: "0.0.0.0:55555"
  id: "prod-processor-01"
  processor_addr: "" # Empty for no upstream
  forward_mode: "packets"
  events:
    fallback_to_packets: false
    delivery_profile: "reliable"
    spool:
      dir: "/var/tmp/lippycat-processor-event-spool"
      max_bytes: 1073741824
      max_age: "24h"
      exhaustion_policy: "drop_oldest"
  max_hunters: 100
  max_subscribers: 100
  write_file: "/var/capture/packets.pcap"
  display_stats: true
  enable_detection: true
  filter_file: "" # Resolve the mode-dependent default after effective LI enablement.
  filter_store:
    mode: "auto"
    key_file: "" # Raw 32-byte key-file reference; required in encrypted mode.
    key_id: ""
    read_keys: [] # Prior id=path references; environment equivalent accepts CSV.

  # Per-call PCAP writing (VoIP)
  per_call_pcap:
    enabled: true
    output_dir: "/var/capture/calls"
    file_pattern: "{timestamp}_{callid}.pcap"

  # Auto-rotating PCAP writing (non-VoIP)
  auto_rotate_pcap:
    enabled: true
    output_dir: "/var/capture/bursts"
    file_pattern: "{timestamp}.pcap"
    idle_timeout: "30s"
    max_size: "100M"

  # Command hooks
  pcap_command: "gzip %pcap%"
  voip_command: "/opt/scripts/process-call.sh %callid% %dirname% %caller% %called% %calldate%"
  command_timeout: "30s"
  command_concurrency: 10

  # DNS tunneling detection alerts
  tunneling_command: "/opt/scripts/alert.sh %domain% %score% %srcips%"
  tunneling_threshold: 0.7
  tunneling_debounce: "5m"

  # TLS security
  tls:
    enabled: true
    cert_file: "/etc/lippycat/certs/server.crt"
    key_file: "/etc/lippycat/certs/server.key"
    ca_file: "/etc/lippycat/certs/ca.crt"
    client_auth: true # Mutual TLS
```

## Monitoring

Processors expose several monitoring interfaces:

### 1. Statistics Display

When `--stats` is enabled (default), processors log periodic statistics:

```
INFO: Processor statistics
  hunters=5
  active_connections=5
  packets_received=125430
  packets_forwarded=98234
  packets_dropped=0
  bytes_received=87234567
```

### 2. TUI Client Connections

TUI clients can connect to processors for real-time monitoring:

```bash
# Monitor remote processor
lc tui --remote --nodes-file nodes.yaml
```

See [cmd/tui/CLAUDE.md](../tui/CLAUDE.md) for TUI usage.

### 3. Hunter Health Monitoring

Processors track hunter health via heartbeat streaming:

- Connection status
- Packet statistics
- Flow control state
- Latency metrics

New hunters offer heartbeat generation version `1`. A compatible processor selects version `1` and issues an opaque 32-byte token for that registration. Every heartbeat echoes the token; the stream keeps one hunter ID and token, with only one active heartbeat stream per registration. A heartbeat with a wrong or obsolete token, including a delayed first heartbeat from an old registration, is rejected before health or statistics change. Malformed or unsupported negotiation fails closed. The private, ephemeral token correlates stream ownership; it does not replace authentication or capture authorization.

Version `0` with an empty token remains an explicit legacy compatibility mode; a new hunter logs `WARN` when it is selected. A new processor pins an established legacy stream to its original registration and refuses it after replacement, but a delayed first legacy heartbeat remains unfenced. Legacy compatibility therefore does not provide the negotiated generation guarantee. Heartbeat fencing changes no packet custody or event delivery contract.

The displayed last-heartbeat time is initialized at registration, then refreshed by processor receipt of an accepted heartbeat or packet activity. Sender timestamps are diagnostic, not freshness authority. Stale detection and cleanup use the processor’s local monotonic receive clock; existing intervals and timeouts are unchanged. Packet activity can refresh this time without a new source health or statistics report, so a recent value does not prove fresh source statistics or capture authority.

## Performance Tuning

### Connection Limits

```bash
# Support many hunters (adjust based on RAM)
lc process --max-hunters 500 --max-subscribers 200

# Unlimited TUI subscribers
lc process --max-subscribers 0
```

**Guidelines:**

- Each hunter: ~5-10MB RAM
- Each subscriber: ~2-5MB RAM
- Monitor system resources under load

### PCAP Write Performance

When writing to PCAP files at high packet rates:

```bash
# Use fast disk (SSD/NVMe)
lc process --write-file /fast-disk/capture.pcap

# Consider PCAP rotation (future feature)
# Currently, processor writes a single continuous PCAP file
```

### Flow Control

Processors automatically manage flow control with hunters:

- `CONTINUE` - Normal operation
- `SLOW` - Queue 30-70% full, slow down
- `PAUSE` - Queue >90% full, pause data sending
- `RESUME` - Queue below threshold, resume

Flow control prevents memory exhaustion when processor cannot keep up with hunter traffic.

## Resilience Features

Processors are designed to survive network disruptions and temporary outages:

### Network Interruption Tolerance

**Lenient keepalive settings** tolerate temporary delays (laptop standby, network hiccups):

- 30s ping interval (vs. aggressive 10s)
- 20s timeout for acknowledgment
- Combined with TCP keepalive on hunter connections

**Benefit:** Hunters survive brief disconnections (<50s) without reconnecting.

### Stale Hunter Detection

**Fast cleanup** removes truly dead hunters while allowing recovery:

- 2min cleanup interval (check for stale hunters)
- 5min grace period (hunter must be unresponsive for 5min to be removed)

**Benefit:** Dead hunters cleaned up quickly, live hunters with temporary issues aren't prematurely removed.

## Best Practices

1. **Always use mutual TLS in production** - TLS is enabled by default, use `--tls-client-auth` for mutual authentication
2. **Set meaningful processor IDs** - Use `--processor-id` for identification
3. **Configure filter files** - Use `--filter-file` for persistent filter storage
4. **Monitor hunter connections** - Use TUI or check logs for hunter health
5. **Use hierarchical mode for scale** - Deploy edge processors to reduce central load
6. **Enable protocol detection** - Provides valuable metadata (minimal overhead)
7. **Write PCAPs for compliance** - Use `--write-file` for audit trails
8. **Set connection limits** - Use `--max-hunters` to prevent resource exhaustion

## Troubleshooting

### No Hunters Connecting

```bash
# Check processor is listening
ss -tlnp | grep 55555

# Verify TLS configuration
openssl s_client -connect processor:55555 -CAfile ca.crt

# Check firewall
sudo iptables -L -n | grep 55555
```

### High Memory Usage

```bash
# Reduce connection limits
lc process --max-hunters 50 --max-subscribers 20

# Check for hunter packet floods
# (look for hunters with very high packet rates in logs)

# Disable PCAP writing if not needed
lc process --write-file ""  # Empty string disables
```

### Filter Distribution Not Working

```bash
# Verify filter file exists and is valid YAML
cat ~/.config/lippycat/filters.yaml

# Check processor logs for filter load errors
# Look for "Loaded N filters" message

# Verify hunters are subscribing to filters
# (check hunter logs for "Received filter update")
```

## Virtual Interface Integration

**Status:** Production-ready (v0.2.10+, Linux only)

Expose aggregated packet streams from multiple hunters to third-party tools (Wireshark, tcpdump, Snort) via virtual TAP/TUN interface.

### Use Case

Centralized monitoring of distributed capture from multiple edge sites.

### Quick Start

```bash
# Processor with virtual interface
lc process --listen 0.0.0.0:55555 --virtual-interface --tls-cert server.crt --tls-key server.key

# Edge site hunters
sudo lc hunt --processor processor:55555 --interface eth0 --tls-ca ca.crt

# Monitor aggregated stream from all hunters
wireshark -i lc0
```

### Configuration

```bash
--virtual-interface              # Enable virtual interface
--vif-name lc0                   # Interface name (default: lc0)
--vif-type tap                   # Interface type: tap or tun (default: tap)
--vif-buffer-size 4096           # Injection queue size
```

YAML configuration:

```yaml
virtual_interface:
  enabled: true
  name: lc0
  type: tap
  buffer_size: 4096
```

### Permissions

Requires `CAP_NET_ADMIN` capability:

```bash
# Recommended: File capabilities
sudo setcap cap_net_admin+ep /usr/local/bin/lc
lc process --listen 0.0.0.0:55555 --virtual-interface

# Alternative: Run as root
sudo lc process --listen 0.0.0.0:55555 --virtual-interface
```

### Multi-Hunter Monitoring

All packets from connected hunters appear on a single virtual interface:

```bash
# Processor aggregates from all hunters
lc process --virtual-interface

# Single Wireshark instance shows traffic from ALL hunters
wireshark -i lc0

# Or run IDS on aggregated stream
snort -i lc0 -c /etc/snort/snort.conf
```

**See:** [docs/VIRTUAL_INTERFACE.md](../../docs/VIRTUAL_INTERFACE.md) for complete guide and tool integration examples.

## See Also

- [cmd/hunt/CLAUDE.md](../hunt/CLAUDE.md) - Hunter node configuration
- [cmd/tui/CLAUDE.md](../tui/CLAUDE.md) - TUI monitoring interface
- [docs/DISTRIBUTED_MODE.md](../../docs/DISTRIBUTED_MODE.md) - Complete distributed architecture guide
- [docs/VIRTUAL_INTERFACE.md](../../docs/VIRTUAL_INTERFACE.md) - Virtual interface guide and tool integration
- [docs/SECURITY.md](../../docs/SECURITY.md) - TLS/mTLS setup and security best practices
- [docs/operational-procedures.md](../../docs/operational-procedures.md) - Production operations guide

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

### Complete ADMF task definitions

LI defaults to compatibility admission for partial ADMF snapshots. Enable
`--li-admf-complete-task-contract` only after establishing complete task
definitions and repairing held unknown-window tasks, or verifying that a
complete startup snapshot will replace them. The startup policy holds new
incomplete pull definitions as non-enforcing candidates until completed.
Use `processor.li.admf_complete_task_contract: true` in YAML. See the
[LI definition convergence and rollout guidance](../../docs/LI_INTEGRATION.md#complete-task-contract-and-definition-convergence)
for lifecycle completeness, replay, and the lack of authoritative pull freshness.

## Central call selection and overlap suppression

VoIP selection uses the shared learned-rule engine for bounded bindings, expiry,
source scope and installation. SIP interpretation and RTP/RTCP qualification stay
in the VoIP adapter, the only production adapter. Existing configuration stays
valid; there is no public generic-rule syntax or RADIUS subscriber-rule adapter.
New peers prefer generic control, with exact legacy VoIP compatibility for
explicitly unsupported peers. Typed packet evidence is negotiated separately:
upgrade receivers and every relay before producers, and check effective
installation rather than treating a kernel endpoint hit as capture authority.
See [control and evidence compatibility](../../docs/DISTRIBUTED_MEDIA.md#control-compatibility-and-packet-evidence).

Enable `processor.voip.media_rules.enabled` with explicit hunter/interface/domain
mappings to select calls centrally and publish temporary RTP/RTCP rules. A new
hunter can capture an existing selected call without observing its INVITE or
waiting for another SDP offer. Candidate SIP must reach the processor; use the
hunter's explicit `--signalling-policy all` when selection patterns remain local.

The 13 shared media-rule settings are type-checked before startup, including
disabled configurations. Existing zero defaults remain; malformed values and
subscription-channel allocation overflow are rejected before resource acquisition.
See the [configuration reference](../../docs/manual/src/appendices/config-reference.md#learned-rule-configuration-compatibility)
for accepted types and the separate publisher settings.

Publisher source mappings and call lifetimes are also validated before debug or
persistent storage opens. Domain IDs retain their full uint32 range without
coercion or wrapping. The complete checked configuration is retained for startup;
enabled publication still requires valid mappings and the actual processor ID.

Create a managed selector with `lc set filter --distribution-scope local_only`.
The default remains `distributed`; local-only filters are stored and matched
centrally and omitted from hunter snapshots/updates. Existing distributed copies
are withdrawn when scope changes.

`processor.packet_dedup.enabled` optionally suppresses bounded cross-hunter
observations independently for each output/analysis owner after source validation.
It defaults to disabled and preserves raw ingress/receipt accounting. See
[distributed media selection](../../docs/DISTRIBUTED_MEDIA.md) for configuration,
resource defaults, exact consumer boundaries and LI integration/migration.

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

### Structured DNS notices

`--dns-notices` enables canonical DNS tunneling findings without requiring
`--tunneling-command`. Use `--log-dir ./logs --log-streams notice` for the optional
TSV/JSONL notice stream; the default seven streams remain unchanged. Shared
`--dns-notice-threshold` and `--dns-notice-debounce` options retain the existing
threshold/debounce aliases. Packet-mode processors own analysis; event-mode
processors receive and relay the edge's findings without rescoring or executing
command hooks for received/replayed notices. Fresh local findings can still use
the existing bounded command hook and substitutions.

See the [DNS notice guide](../../docs/manual/src/part5-advanced/dns.md#structured-dns-security-notices)
for capture-time state bounds, scope isolation, evidence/redaction, query fields,
command limits, and separate log/TUI/action delivery guarantees.
