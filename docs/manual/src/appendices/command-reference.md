# Appendix A: Command Reference {#appendix-a-command-reference}

This appendix provides a complete reference of all lippycat CLI commands, subcommands, and flags. For tutorials and usage examples, see the relevant chapters in the manual.

> **Tip:** Run `lc <command> --help` for the most up-to-date flag information for any command.

## Command Tree {#command-tree}

<!-- i18n:skip -->

```
lc
├── sniff                  Capture packets (CLI output)
│   ├── voip               VoIP-specific capture
│   ├── dns                DNS-specific capture
│   ├── tls                TLS-specific capture
│   ├── http               HTTP-specific capture
│   ├── email              Email-specific capture
│   └── radius             RADIUS UDP capture
├── tap                    Standalone capture + processor
│   ├── voip               VoIP standalone capture
│   ├── dns                DNS standalone capture
│   ├── tls                TLS standalone capture
│   ├── http               HTTP standalone capture
│   ├── email              Email standalone capture
│   └── radius             RADIUS standalone capture
├── hunt                   Distributed edge capture
│   ├── voip               VoIP hunter
│   ├── dns                DNS hunter
│   ├── tls                TLS hunter
│   ├── http               HTTP hunter
│   ├── email              Email hunter
│   └── radius             RADIUS hunter
├── process                Central aggregation node
├── watch                  Interactive TUI
│   ├── live               Live capture TUI
│   ├── file               PCAP file analysis TUI
│   └── remote             Remote node monitoring TUI
├── list                   List resources
│   ├── interfaces         List network interfaces
│   ├── hunters            List connected hunters
│   └── filters            List active filters
├── show                   Display diagnostics
│   ├── status             Processor status
│   ├── hunter             Specific hunter details
│   ├── topology           Distributed topology
│   ├── filter             Filter details
│   └── config             Local configuration
├── set                    Configure resources
│   ├── filter             Create/update a filter
│   ├── packet-spool       Initialize a raw source spool (offline)
│   ├── packet-custody     Initialize raw receiver custody (offline)
│   └── policy-store       Initialize encrypted signed policy (offline)
├── rm                     Remove resources
│   ├── filter             Remove a filter
│   ├── packet-spool       Purge raw sender payload (offline)
│   └── event-spool        Purge event sender payload (offline)
├── migrate                Offline encrypted store initialization/migration
│   ├── filter-store       Managed filters (all/cli/processor/tap builds)
│   └── li-state           Administrative state (LI builds only)
└── completion             Shell completions
    ├── bash
    ├── zsh
    ├── fish
    └── powershell
```

## Global Flags {#global-flags}

These flags apply to all commands. See [Configuration File Locations](config-reference.md#configuration-file-locations) for effective-user home discovery, exclusive explicit paths, and selected-file errors.

| Flag        | Short | Type   | Default                          | Description               |
| ----------- | ----- | ------ | -------------------------------- | ------------------------- |
| `--config`  | `-c`  | string | `~/.config/lippycat/config.yaml` | Path to config file       |
| `--help`    | `-h`  |        |                                  | Help for the command      |
| `--version` | `-v`  |        |                                  | Print version information |

---

## Shared Flag Groups {#shared-flag-groups}

Several flag groups appear across multiple commands. They are documented here once and referenced by name in each command section.

### Capture Flags {#capture-flags}

Used by `sniff`, `hunt`, and `tap` for packet capture configuration.

| Flag                          | Short | Type   | Default    | Description                                                |
| ----------------------------- | ----- | ------ | ---------- | ---------------------------------------------------------- |
| `--interface`                 | `-i`  | string | `any`      | Network interface to capture on                            |
| `--read-file` | | string array | `[]` | Hunt/tap ordered file input; repeat once per literal path |
| `--replay-pace` | | boolean | `false` | Hunt/tap cancellable timestamp pacing; requires file input |
| `--replay-count` | | integer | `1` | Total hunt/tap file-list passes, including the first; `1..4294967295`, requires file input |
| `--replay-max-packet-bytes` | | integer | `1048576` | Captured packet bytes per record. File input required. |
| `--replay-max-record-bytes` | | integer | `16777216` | Decoded record bytes, including framing and metadata. File input required. |
| `--replay-max-reader-bytes` | | integer | `67108864` | Aggregate reader buffering and reserved workspace bytes. File input required. |
| `--replay-max-temp-bytes` | | integer | `1073741824` | Task-owned temporary storage bytes; streaming does not force spooling. File input required. |
| `--replay-max-files` | | integer | `1024` | Sequential file arguments; duplicate paths count separately. File input required. |
| `--replay-max-interfaces` | | integer | `4096` | Aggregate active interface descriptors across open readers. File input required. |
| `--filter`                    | `-f`  | string |            | BPF filter expression (see [Appendix C](bpf-reference.md)) |
| `--promisc` / `--promiscuous` | `-p`  | bool   | `false`    | Enable promiscuous mode                                    |
| `--pcap-buffer-size`          |       | int    | `16777216` | PCAP kernel buffer size in bytes (16 MB)                   |

### TLS Client Flags {#tls-client-flags}

Used by commands that connect to a remote processor as a client.

| Flag                | Type   | Default | Description                                           |
| ------------------- | ------ | ------- | ----------------------------------------------------- |
| `--tls-ca`          | string |         | CA certificate file for server verification           |
| `--tls-cert`        | string |         | Client certificate file (for mTLS)                    |
| `--tls-key`         | string |         | Client private key file (for mTLS)                    |
| `--tls-skip-verify` | bool   | `false` | Skip server certificate verification                  |
| `--tls-server-name` | string |         | Override server name for TLS verification             |
| `--insecure`        | bool   | `false` | Disable TLS (blocked when `LIPPYCAT_PRODUCTION=true`) |

### TLS Server Flags {#tls-server-flags}

Used by `process` and `tap` for serving gRPC with TLS.

| Flag                | Type   | Default | Description                                   |
| ------------------- | ------ | ------- | --------------------------------------------- |
| `--tls-cert`        | string |         | Server certificate file                       |
| `--tls-key`         | string |         | Server private key file                       |
| `--tls-ca`          | string |         | CA certificate for client verification (mTLS) |
| `--tls-client-auth` | bool   | `false` | Require client certificates (mTLS)            |

TLS is enabled by default for `process` and `tap` unless `--insecure` is set. Provide `--tls-cert` and `--tls-key` for encrypted serving.

### Managed Storage Flags {#managed-storage-flags}

These flags apply to `process` and every `tap` protocol. Key options contain
references to private files holding exactly 32 raw bytes.

| Flag                                     | Default        | Description                                                                                           |
| ---------------------------------------- | -------------- | ----------------------------------------------------------------------------------------------------- |
| `--filter-file`                          | Mode-dependent | Explicit snapshot path; defaults to `~/.config/lippycat/filters.yaml` or `filters.enc`.               |
| `--filter-store-mode`                    | `auto`         | `auto`, `yaml`, or `encrypted`; auto selects encryption when LI is enabled. LI rejects explicit YAML. |
| `--filter-store-key-id`                  | Empty          | Active filter key ID; required in encrypted mode.                                                     |
| `--filter-store-key-file`                | Empty          | Active filter key file; required in encrypted mode.                                                   |
| `--filter-store-read-key`                | Empty          | Repeatable prior filter key `id=path`, at most four.                                                  |
| `--li-state-file`                        | Empty          | LI builds only; encrypted administrative snapshot path, or disabled when empty.                       |
| `--li-state-key-id`                      | Empty          | Active administrative key ID; required with a state file.                                             |
| `--li-state-key-file`                    | Empty          | Independent administrative key file.                                                                  |
| `--li-state-read-key`                    | Empty          | Repeatable prior administrative key `id=path`, at most four.                                          |
| `--li-delivery-x3-spool-dir`             | Empty          | Independent encrypted X3 journal; requires encrypted state and ADMF startup reconciliation.           |
| `--li-delivery-x3-spool-max-bytes`       | `0`            | Required positive allocated disk budget when X3 persistence is enabled.                               |
| `--li-delivery-x3-spool-key-id`          | Empty          | Active X3 journal key ID.                                                                             |
| `--li-delivery-x3-spool-key-file`        | Empty          | Independent private raw 32-byte X3 key.                                                               |
| `--li-delivery-x3-spool-read-key`        | Empty          | Repeatable prior X3 `id=path`, at most four.                                                          |
| `--li-delivery-x3-max-age`               | `0`            | Original-admission retention; must be positive for persistent X3.                                     |
| `--li-delivery-x3-spool-export-manifest` | Empty          | Export exact held X3 identities to a private file.                                                    |
| `--li-delivery-x3-spool-replay-policy`   | `hold`         | Recovered X3 policy: `hold` for authorization or `purge` for durable discard.                         |
| `--li-delivery-x3-spool-replay-manifest` | Empty          | Request exact historical replay after current ADMF reconciliation.                                    |

Encrypted snapshots must already be initialized or explicitly migrated with the
node stopped. `lc migrate filter-store --init --destination PATH --key-id ID
--key-file PATH` creates an empty store. Existing YAML requires `--source-format
yaml --source PATH` instead of `--init`. LI builds provide `lc migrate li-state`
with the same initialization options and `--source-format json` for legacy state.
Same-path conversion requires `--in-place`; interruption recovery uses the
identical command with `--resume`. See the
[offline migration reference](https://github.com/endorses/lippycat/blob/main/cmd/migrate/README.md)
for source preservation and RADIUS allocator handling.

For Linux snapshot key rotation, select `--source-format encrypted`, provide the
old active `--source-key-id`/`--source-key-file` and the fresh output
`--key-id`/`--key-file`. Prior `--read-key` references then belong to the source.
Source and destination must share a private parent directory; same-path rotation
requires `--in-place`. `--max-working-bytes` caps allocated rotation workspace
(default 134217728). LI rotation preserves the optional allocator pin and rejects
`--radius-state-file`. Use the identical command with `--resume` after interruption;
update runtime configuration yourself after successful completion.

### Connection Flags {#connection-flags}

Used by `list filters`, `show`, `set filter`, and `rm filter` to connect to a processor.

| Flag          | Short | Type   | Default | Description                     |
| ------------- | ----- | ------ | ------- | ------------------------------- |
| `--processor` | `-P`  | string |         | Processor address (`host:port`) |
| `--insecure`  |       | bool   | `false` | Disable TLS                     |

Plus the [TLS Client Flags](#tls-client-flags) above.

### GPU Flags {#gpu-flags}

Used by CUDA builds of `sniff voip`, `hunt`, and `tap` for GPU-accelerated filtering. In non-CUDA builds these flags are not registered, except `watch live` has its own local GPU flags.

| Flag                   | Short | Type   | Default | Description                                                            |
| ---------------------- | ----- | ------ | ------- | ---------------------------------------------------------------------- |
| `--gpu-backend`        | `-g`  | string | `auto`  | GPU backend: `auto`, `cuda`, `opencl`, `cpu-simd`, `disabled`          |
| `--gpu-batch-size`     |       | int    | varies  | Packets per GPU batch (default 1024 for sniff, 100 for hunt)           |
| `--gpu-enable`         |       | bool   | `true`  | Enable GPU acceleration (`sniff voip`, CUDA builds only)               |
| `--gpu-max-memory`     |       | string |         | Maximum GPU memory allocation                                          |
| `--enable-voip-filter` |       | bool   | `false` | Enable GPU-accelerated VoIP filtering on hunter/tap (CUDA builds only) |

### Virtual Interface Flags {#virtual-interface-flags}

Used by `sniff`, `process`, and `tap` for virtual network interface output.

| Flag                    | Short | Type     | Default | Description                                                    |
| ----------------------- | ----- | -------- | ------- | -------------------------------------------------------------- |
| `--virtual-interface`   | `-V`  | bool     | `false` | Enable virtual interface output                                |
| `--vif-name`            |       | string   | `lc0`   | Virtual interface name                                         |
| `--vif-type`            |       | string   | `tap`   | Interface type: `tap` or `tun`                                 |
| `--vif-buffer-size`     |       | int      | `65536` | Write buffer size in bytes                                     |
| `--vif-drop-privileges` |       | string   |         | Drop privileges to this user after interface creation          |
| `--vif-netns`           |       | string   |         | Target network namespace                                       |
| `--vif-replay-timing`   |       | bool     | `false` | Replay with original packet timing (sniff only)                |
| `--vif-startup-delay`   |       | duration | `3s`    | Delay before writing to allow consumers to attach (sniff only) |

### PCAP Output Flags {#pcap-output-flags}

Used by `tap` and `process` for writing captured packets to disk.

| Flag                         | Type     | Default   | Description                                                                   |
| ---------------------------- | -------- | --------- | ----------------------------------------------------------------------------- |
| `--write-file`               | string   |           | Write all packets to a single PCAP file                                       |
| `--per-call-pcap`            | bool     | `false`   | Write per-call PCAP files (VoIP)                                              |
| `--per-call-pcap-dir`        | string   | `./pcaps` | Directory for per-call PCAP files                                             |
| `--per-call-pcap-pattern`    | string   |           | Filename pattern for per-call PCAPs                                           |
| `--auto-rotate-pcap`         | bool     | `false`   | Enable auto-rotating PCAP files                                               |
| `--auto-rotate-pcap-dir`     | string   |           | Directory for rotated PCAP files                                              |
| `--auto-rotate-pcap-pattern` | string   |           | Filename pattern for rotated PCAPs                                            |
| `--auto-rotate-max-size`     | string   |           | Maximum file size before rotation                                             |
| `--auto-rotate-idle-timeout` | duration |           | Close file after idle period                                                  |
| `--pcap-command`             | string   |           | Command to run on completed PCAP files (`%pcap%` placeholder)                 |
| `--voip-command`             | string   |           | Command to run on completed VoIP calls (`%callid%`, `%dirname%` placeholders) |
| `--command-concurrency`      | int      | `10`      | Maximum concurrent command executions                                         |
| `--command-timeout`          | duration | `30s`     | Timeout for command execution                                                 |

### Structured Protocol Log Flags {#structured-protocol-log-flags}

Used by `sniff`, `process`, and `tap`. Logging remains disabled until
`--log-dir` is set. See [Structured Protocol Logs](../part5-advanced/structured-protocol-logs.md)
for stream schemas, completeness semantics, rotation, and privacy guidance.

| Flag                               | Type     | Default                               | Description                                            |
| ---------------------------------- | -------- | ------------------------------------- | ------------------------------------------------------ |
| `--event-queue-size`               | int      | `20000`                               | Normalized protocol-event queue capacity               |
| `--event-drop-policy`              | string   | `drop_new`                            | Normalized event overflow policy                       |
| `--log-dir`                        | string   |                                       | Directory for structured log files; enables logging    |
| `--log-format`                     | string   | `tsv`                                 | Output format: `tsv` or `json` (JSONL)                 |
| `--log-streams`                    | strings  | `conn,dns,ssl,http,smtp,files,radius` | Enabled streams                                        |
| `--log-include-http-headers`       | bool     | `false`                               | Preserve full HTTP header maps in normalized events    |
| `--log-include-email-body-preview` | bool     | `false`                               | Permit sensitive email body previews for file analysis |
| `--log-rotate-interval`            | duration | `1h`                                  | Periodic rotation interval; `0` disables it            |
| `--log-queue-size`                 | int      | `10000`                               | Queue capacity for each output stream                  |
| `--log-post-rotate-command`        | string   |                                       | Command after rotation; `%log%` is the rotated path    |
| `--log-emit-stage`                 | string   | `terminal`                            | `process`/`tap` only: `terminal`, `all`, or `none`     |
| `--extract-files`                  | bool     | `false`                               | Extract bounded HTTP and SMTP files                    |
| `--extract-files-dir`              | string   |                                       | Required output directory when extraction is enabled   |
| `--extract-files-max-size`         | int64    | `10485760`                            | Maximum bytes analyzed or extracted per file           |
| `--extract-files-total-size`       | int64    | `104857600`                           | Process-lifetime extracted-byte limit                  |

### Network Observation Flags {#network-observation-flags}

These shared flags configure analysis in `sniff`, `hunt`, `process`, `tap`, and
`watch`; they do not enable file logging. Inventory is enabled by default for all
observed eligible unicast hosts and services. Use `--inventory-local-cidrs` as an
optional subject filter, or disable inventory with `--inventory=false`. The
matching YAML keys and validation rules are listed under [Network Observation Settings](config-reference.md#network-observation-settings).

| Flag                             | Default   | Meaning                                 |
| -------------------------------- | --------- | --------------------------------------- |
| `--inventory`                    | `true`    | Produce known-host/service observations |
| `--inventory-local-cidrs`        | unset     | Optional IPv4/IPv6 subject filter       |
| `--inventory-max-entries`        | `16384`   | Global inventory entry cap              |
| `--inventory-max-bytes`          | `8388608` | Global accounted inventory byte cap     |
| `--inventory-scope-max-entries`  | `4096`    | Per-scope inventory entry cap           |
| `--inventory-scope-max-bytes`    | `2097152` | Per-scope accounted inventory byte cap  |
| `--inventory-retention`          | `24h`     | Inventory deduplication window       |
| `--dhcp-association-max-entries` | `4096`    | DHCP association entry cap              |
| `--dhcp-association-max-bytes`   | `4194304` | Accounted DHCP association byte cap     |
| `--dhcp-association-timeout`     | `2m`      | DHCP capture-time association timeout   |
| `--ntp-association-max-entries`  | `4096`    | NTP association entry cap               |
| `--ntp-association-max-bytes`    | `4194304` | Accounted NTP association byte cap      |
| `--ntp-association-timeout`      | `30s`     | NTP capture-time association timeout    |

### LI Flags {#li-flags}

Used by `process` and `tap`. Requires the `li` build tag (`make processor-li`, `make tap-li`, or `make build-li`).
When `--li-enabled` is set, the X1 listen address, server certificate, server key,
and ADMF client CA are all required; incomplete X1 TLS configuration causes
startup to fail.

See [Chapter 14: Lawful Interception](../part5-advanced/lawful-interception.md) for details.

| Flag                                      | Type     | Default     | Description                                                                             |
| ----------------------------------------- | -------- | ----------- | --------------------------------------------------------------------------------------- |
| `--li-enabled`                            | bool     | `false`     | Enable Lawful Interception support                                                      |
| `--li-x1-listen`                          | string   |             | X1 (ADMF) HTTPS listen address                                                          |
| `--li-x1-tls-cert`                        | string   |             | X1 server TLS certificate                                                               |
| `--li-x1-tls-key`                         | string   |             | X1 server TLS private key                                                               |
| `--li-x1-tls-ca`                          | string   |             | **Required when LI is enabled.** CA certificate used to verify ADMF client certificates |
| `--li-delivery-tls-cert`                  | string   |             | X2/X3 delivery client certificate                                                       |
| `--li-delivery-tls-key`                   | string   |             | X2/X3 delivery client private key                                                       |
| `--li-delivery-tls-ca`                    | string   |             | X2/X3 delivery CA certificate (MDF verification)                                        |
| `--li-delivery-timestamp-format`          | string   | `legacy-12` | Timestamp encoding: `legacy-12` or `etsi-8`; independent startup setting.               |
| `--li-delivery-matched-target-format`     | string   | `bare`      | Matched target encoding: `bare` or `target-identifier`; independent startup setting.    |
| `--li-iri-policy-profile`                 | string   |             | JSON profile for national IRI event mappings and known POI facts.                       |
| `--li-delivery-queue-size`                | int      | `10000`     | Maximum queued X2/X3 PDUs per destination                                               |
| `--li-delivery-send-timeout`              | duration | `5s`        | Timeout for each delivery write                                                         |
| `--li-delivery-reconnect-initial-backoff` | duration | `500ms`     | Initial MDF reconnect backoff                                                           |
| `--li-delivery-reconnect-max-backoff`     | duration | `5s`        | Maximum MDF reconnect backoff                                                           |
| `--li-delivery-keepalive-idle`            | duration | `15s`       | Idle time before TCP keepalive probes                                                   |
| `--li-delivery-keepalive-interval`        | duration | `5s`        | TCP keepalive probe interval                                                            |
| `--li-delivery-keepalive-count`           | int      | `3`         | Failed probes before disconnect                                                         |
| `--li-delivery-shutdown-timeout`          | duration | `10s`       | Maximum LI queue flush time during shutdown                                             |
| `--li-admf-endpoint`                      | string   |             | ADMF HTTPS endpoint URL                                                                 |
| `--li-admf-tls-cert`                      | string   |             | Client certificate for ADMF connection                                                  |
| `--li-admf-tls-key`                       | string   |             | Client private key for ADMF connection                                                  |
| `--li-admf-tls-ca`                        | string   |             | CA certificate for ADMF server verification                                             |
| `--li-admf-keepalive`                     | duration | `30s`       | ADMF keepalive interval (0 = disabled)                                                  |
| `--li-admf-sync-on-startup`               | bool     | `true`      | Query ADMF for state on startup                                                         |
| `--li-admf-sync-timeout`                  | duration | `30s`       | Timeout for startup state sync                                                          |
| `--li-admf-reconcile-interval`            | duration | `5m`        | Periodic ADMF reconciliation interval (0 = disabled)                                    |

---

## Commands {#commands}

### `lc sniff` {#lc-sniff}

Capture and display packets from a network interface or PCAP file. Output is written to stdout in the specified format.

<!-- i18n:skip -->

```
lc sniff [flags]
```

| Flag                  | Short | Type     | Default | Description                                                 |
| --------------------- | ----- | -------- | ------- | ----------------------------------------------------------- |
| `--interface`         | `-i`  | string   | `any`   | Network interface to capture on                             |
| `--filter`            | `-f`  | string   |         | BPF filter expression                                       |
| `--promiscuous`       | `-p`  | bool     | `false` | Enable promiscuous mode                                     |
| `--read-file`         | `-r`  | string   |         | Read packets from PCAP file                                 |
| `--replay-loop`       |       | int      | `1`     | Number of PCAP replay passes; `0` repeats until interrupted |
| `--replay-loop-delay` |       | duration | `0s`    | Delay between PCAP replay passes                            |
| `--write-file`        | `-w`  | string   |         | Write packets to PCAP file                                  |
| `--format`            |       | string   | `json`  | Output format: `json` or `text`                             |
| `--quiet`             | `-q`  | bool     | `false` | Suppress non-packet output                                  |

Plus [Virtual Interface Flags](#virtual-interface-flags) and
[Structured Protocol Log Flags](#structured-protocol-log-flags).

See [Chapter 4: CLI Capture with `lc sniff`](../part2-local-capture/sniff.md).

---

### `lc sniff voip` {#lc-sniff-voip}

VoIP-specific capture with SIP/RTP analysis, call tracking, and optional GPU acceleration.

<!-- i18n:skip -->

```
lc sniff voip [flags]
```

Inherits all `lc sniff` flags, plus:

**VoIP Filtering**

| Flag               | Short | Type   | Default | Description                            |
| ------------------ | ----- | ------ | ------- | -------------------------------------- |
| `--sip-user`       |       | string |         | Filter by SIP user                     |
| `--sip-port`       | `-S`  | string |         | SIP signaling port(s), comma-separated |
| `--rtp-port-range` | `-R`  | string |         | RTP port range (e.g., `10000-20000`)   |

For `sniff voip`, the legacy `--udp-only` flag is hidden and deprecated. Use `--sip-port` and `--rtp-port-range` to narrow capture while retaining TCP SIP.

**TCP Performance**

| Flag                     | Type   | Default    | Description                                                                            |
| ------------------------ | ------ | ---------- | -------------------------------------------------------------------------------------- |
| `--tcp-performance-mode` | string | `balanced` | TCP mode: `balanced`, `throughput`, `latency`, `memory`                                |
| `--tcp-max-goroutines`   | int    | `0`        | Advisory stream goroutine warning threshold (0 = use default); does not reject streams |
| `--tcp-*`                |        |            | Various TCP reassembly tuning flags                                                    |

**GPU Acceleration**

| Flag               | Short | Type   | Default | Description                                                   |
| ------------------ | ----- | ------ | ------- | ------------------------------------------------------------- |
| `--gpu-backend`    | `-g`  | string | `auto`  | GPU backend: `auto`, `cuda`, `opencl`, `cpu-simd`, `disabled` |
| `--gpu-batch-size` |       | int    | `1024`  | Packets per GPU batch                                         |
| `--gpu-enable`     |       | bool   | `true`  | Enable GPU acceleration                                       |
| `--gpu-max-memory` |       | string |         | Maximum GPU memory allocation                                 |

**PCAP Output**

| Flag                  | Type     | Default | Description                                                |
| --------------------- | -------- | ------- | ---------------------------------------------------------- |
| `--pcap-grace-period` | duration | `5s`    | Grace period before closing call PCAP files after call end |

See [Chapter 4: CLI Capture with `lc sniff`](../part2-local-capture/sniff.md) and [Chapter 13: Performance Optimization](../part5-advanced/performance.md).

---

### `lc sniff dns` {#lc-sniff-dns}

DNS-specific capture with domain filtering and tunnel detection.

<!-- i18n:skip -->

```
lc sniff dns [flags]
```

Inherits all `lc sniff` flags, plus:

| Flag                 | Type   | Default | Description                            |
| -------------------- | ------ | ------- | -------------------------------------- |
| `--dns-port`         | string | `53`    | DNS port(s) to monitor                 |
| `--domain`           | string |         | Filter by domain name                  |
| `--domains-file`     | string |         | File containing domains (one per line) |
| `--detect-tunneling` | bool   | `true`  | Enable DNS tunneling detection         |
| `--track-queries`    | bool   | `true`  | Track query/response pairs             |
| `--udp-only`         | bool   | `false` | Capture UDP only                       |

---

### `lc sniff tls` {#lc-sniff-tls}

TLS-specific capture with SNI filtering and JA3/JA4 fingerprinting.

<!-- i18n:skip -->

```
lc sniff tls [flags]
```

Inherits all `lc sniff` flags, plus:

| Flag                  | Type   | Default | Description                            |
| --------------------- | ------ | ------- | -------------------------------------- |
| `--tls-port`          | string | `443`   | TLS port(s) to monitor                 |
| `--sni`               | string |         | Filter by SNI (Server Name Indication) |
| `--sni-file`          | string |         | File containing SNI values             |
| `--ja3`               | string |         | Filter by JA3 fingerprint              |
| `--ja3-file`          | string |         | File containing JA3 fingerprints       |
| `--ja3s`              | string |         | Filter by JA3S (server) fingerprint    |
| `--ja3s-file`         | string |         | File containing JA3S fingerprints      |
| `--ja4`               | string |         | Filter by JA4 fingerprint              |
| `--ja4-file`          | string |         | File containing JA4 fingerprints       |
| `--track-connections` | bool   | `true`  | Track TLS connection state             |

---

### `lc sniff http` {#lc-sniff-http}

HTTP-specific capture with header and content filtering.

<!-- i18n:skip -->

```
lc sniff http [flags]
```

Inherits all `lc sniff` flags, plus:

| Flag                   | Type   | Default                  | Description                           |
| ---------------------- | ------ | ------------------------ | ------------------------------------- |
| `--http-port`          | string | `80,8080,8000,3000,8888` | HTTP port(s) to monitor               |
| `--host`               | string |                          | Filter by Host header                 |
| `--hosts-file`         | string |                          | File containing hostnames             |
| `--path`               | string |                          | Filter by URL path                    |
| `--paths-file`         | string |                          | File containing URL paths             |
| `--method`             | string |                          | Filter by HTTP method                 |
| `--status`             | string |                          | Filter by response status code        |
| `--user-agent`         | string |                          | Filter by User-Agent header           |
| `--user-agents-file`   | string |                          | File containing User-Agent patterns   |
| `--content-type`       | string |                          | Filter by Content-Type header         |
| `--content-types-file` | string |                          | File containing Content-Type values   |
| `--keywords-file`      | string |                          | File containing body keyword filters  |
| `--capture-body`       | bool   | `false`                  | Capture HTTP request/response body    |
| `--max-body-size`      | int    | `65536`                  | Maximum body size to capture (bytes)  |
| `--track-requests`     | bool   | `true`                   | Track request/response pairs          |
| `--tls-keylog`         | string |                          | TLS key log file for HTTPS decryption |
| `--tls-keylog-pipe`    | string |                          | Named pipe for TLS key log            |

---

### `lc sniff email` {#lc-sniff-email}

Email protocol capture with address and subject filtering. Supports SMTP, POP3, and IMAP.

<!-- i18n:skip -->

```
lc sniff email [flags]
```

Inherits all `lc sniff` flags, plus:

**Port Configuration**

| Flag          | Type   | Default      | Description                                    |
| ------------- | ------ | ------------ | ---------------------------------------------- |
| `--smtp-port` | string | `25,587,465` | SMTP port(s)                                   |
| `--pop3-port` | string | `110,995`    | POP3 port(s)                                   |
| `--imap-port` | string | `143,993`    | IMAP port(s)                                   |
| `--protocol`  | string | `all`        | Protocol filter: `all`, `smtp`, `pop3`, `imap` |

**Address Filtering**

| Flag                | Type   | Default | Description                                 |
| ------------------- | ------ | ------- | ------------------------------------------- |
| `--sender`          | string |         | Filter by sender address                    |
| `--senders-file`    | string |         | File containing sender addresses            |
| `--recipient`       | string |         | Filter by recipient address                 |
| `--recipients-file` | string |         | File containing recipient addresses         |
| `--address`         | string |         | Filter by any address (sender or recipient) |
| `--addresses-file`  | string |         | File containing addresses                   |

**Content Filtering**

| Flag               | Type   | Default | Description                          |
| ------------------ | ------ | ------- | ------------------------------------ |
| `--subject`        | string |         | Filter by subject                    |
| `--subjects-file`  | string |         | File containing subjects             |
| `--command`        | string |         | Filter by SMTP command               |
| `--mailbox`        | string |         | Filter by IMAP mailbox               |
| `--capture-body`   | bool   | `false` | Capture message body                 |
| `--max-body-size`  | int    | `65536` | Maximum body size to capture (bytes) |
| `--keywords-file`  | string |         | File containing body keyword filters |
| `--track-sessions` | bool   | `true`  | Track protocol sessions              |

---

### `lc sniff radius` {#lc-sniff-radius}

Capture visible UDP RADIUS authentication and accounting traffic with bounded
request/response association and exact identity criteria.

<!-- i18n:skip -->

```
lc sniff radius [flags]
```

Inherits all `lc sniff` flags and adds the
[shared RADIUS flags](../part5-advanced/radius.md#shared-flags-and-configuration).
It also supports `-w` / `--write-file` for selected-packet PCAP output.

---

### `lc tap` {#lc-tap}

Standalone capture node that combines hunter and processor capabilities. Captures packets locally, runs protocol analysis, serves a TUI interface via gRPC, and writes PCAP files -- all without requiring a separate processor.

<!-- i18n:skip -->

```
lc tap [flags]
```

**Capture**

| Flag                 | Short | Type   | Default    | Description                                                        |
| -------------------- | ----- | ------ | ---------- | ------------------------------------------------------------------ |
| `--interface`        | `-i`  | string | `any`      | Network interface(s) to capture on                                 |
| `--filter`           | `-f`  | string |            | BPF filter expression                                              |
| `--promisc`          | `-p`  | bool   | `false`    | Enable promiscuous mode                                            |
| `--pcap-buffer-size` |       | int    | `16777216` | PCAP kernel buffer size (bytes)                                    |
| `--snaplen`          |       | int    | `262144`   | Captured bytes per packet, `1..1048576`; unsupported requests fail |

**Batching**

| Flag                | Short | Type     | Default | Description                                                |
| ------------------- | ----- | -------- | ------- | ---------------------------------------------------------- |
| `--buffer-size`     | `-b`  | int      | `10000` | Internal packet buffer size                                |
| `--sip-buffer-size` |       | int      | `0`     | SIP priority size; 0 automatically matches `--buffer-size` |
| `--capture-payload-bytes` | | uint64 | `67108864` | Shared byte limit for retained capture input |
| `--batch-size`      |       | int      | `100`   | Packets per batch                                          |
| `--batch-timeout`   |       | duration | `100ms` | Maximum batch wait time                                    |

**Server**

| Flag                              | Short | Type   | Default       | Description                                                          |
| --------------------------------- | ----- | ------ | ------------- | -------------------------------------------------------------------- |
| `--listen`                        | `-l`  | string | `:55555`      | gRPC listen address for hunter and TUI clients                       |
| `--id`                            | `-I`  | string |               | Node identifier                                                      |
| `--max-hunters`                   |       | int    | `0`           | Maximum concurrent hunters (0 = unlimited)                           |
| `--max-subscribers`               |       | int    | `100`         | Maximum concurrent TUI subscribers (0 = unlimited)                   |
| `--event-allow-sensitive-fields`  |       | bool   | `false`       | Permit authorized requests for sensitive HTTP, SMTP, and file fields |
| `--event-allow-file-metadata`     |       | bool   | `false`       | Permit authorized file-metadata requests; never file content         |
| `--event-ingress-profile`         |       | string | `memory-only` | Downstream event acknowledgement: `memory-only` or `reliable`        |
| `--event-ingress-destination-id`  |       | string |               | Logical event custody identity served locally                        |
| `--event-ingress-wal-dir`         |       | string |               | Recoverable ingress WAL; required for reliable profile               |
| `--event-ingress-wal-max-bytes`   |       | int64  | `1073741824`  | Maximum event-ingress WAL size                                       |
| `--event-ingress-max-batch-bytes` |       | int    | `4194304`     | Maximum accepted event batch size                                    |
| `--insecure`                      |       | bool   | `false`       | Disable TLS for gRPC server                                          |
| `--api-key-auth`                  |       | bool   | `false`       | Enable API key authentication                                        |
| `--debug-listen`                  |       | string |               | Enable pprof listener, loopback-only by default                      |
| `--debug-allow-non-loopback`      |       | bool   | `false`       | Permit pprof listener on non-loopback addresses                      |

**Upstream Forwarding**

| Flag                              | Short | Type     | Default                             | Description                                                     |
| --------------------------------- | ----- | -------- | ----------------------------------- | --------------------------------------------------------------- |
| `--processor`                     | `-P`  | string   |                                     | Upstream processor address for forwarding                       |
| `--processors`                    |       | strings  |                                     | Ordered processor candidate addresses                           |
| `--processor-attempt-timeout`     |       | duration | `10s`                               | Deadline for each processor setup attempt                       |
| `--processor-reconnect-attempts`  |       | int      | `1`                                 | Active processor retries; `0` advances immediately              |
| `--forward-mode`                  |       | string   | `packets`                           | Upstream representation: `packets` or `events`                  |
| `--event-fallback-to-packets`     |       | bool     | `false`                             | Permit fallback only in unbound `memory-only` event mode        |
| `--event-delivery-profile`        |       | string   | `reliable`                          | `reliable` or `memory-only` event delivery                      |
| `--event-destination-id`          |       | string   |                                     | Logical immediate receiver for event custody                    |
| `--event-trusted-cert`            |       | string   |                                     | PEM certificate pinning the receiver leaf public key            |
| `--event-spool-dir`               |       | string   | `/var/tmp/lippycat-tap-event-spool` | Recoverable upstream event spool                                |
| `--event-spool-max-bytes`         |       | uint     | `1073741824`                        | Spool byte limit (0 = unlimited)                                |
| `--event-spool-max-age`           |       | duration | `24h`                               | Spool age limit (0 = unlimited)                                 |
| `--event-spool-exhaustion-policy` |       | string   | `drop_oldest`                       | `drop_oldest` or `drop_new`                                     |

**Detection**

| Flag                 | Short | Type   | Default | Description                                       |
| -------------------- | ----- | ------ | ------- | ------------------------------------------------- |
| `--detect`           | `-d`  | bool   | `true`  | Enable protocol detection                         |
| `--filter-file`      |       | string |         | Filter definition file                            |
| `--no-filter-policy` |       | string | `deny`  | Behavior when no filters exist: `allow` or `deny` |

Plus [PCAP Output Flags](#pcap-output-flags), [TLS Server Flags](#tls-server-flags),
[Virtual Interface Flags](#virtual-interface-flags), [GPU Flags](#gpu-flags), and
[Structured Protocol Log Flags](#structured-protocol-log-flags).

See [Chapter 9: Standalone Mode with `lc tap`](../part3-distributed/tap.md).

---

### `lc tap voip` {#lc-tap-voip}

VoIP-specific standalone capture with SIP/RTP analysis and per-call PCAP.

<!-- i18n:skip -->

```
lc tap voip [flags]
```

Inherits all `lc tap` flags, plus:

| Flag                      | Type   | Default    | Description                                                                      |
| ------------------------- | ------ | ---------- | -------------------------------------------------------------------------------- |
| `--sip-user`              | string |            | Filter by SIP user                                                               |
| `--sip-port`              | string |            | Optional SIP port restriction, comma-separated                                   |
| `--rtp-port-range`        | string |            | RTP port range                                                                   |
| `--tcp-performance-mode`  | string | `balanced` | TCP mode: `minimal`, `balanced`, `high_performance`, `low_latency`               |
| `--tcp-reassembly-shards` | int    | `1`        | Flow-sharded TCP reassembly assembler count                                      |
| `--tcp-max-streams`       | int    | `0`        | Active buffered TCP SIP connection cap (both directions per slot; 0 = unlimited) |
| `--pattern-algorithm`     | string | `auto`     | Pattern matching algorithm: `auto`, `linear`, `aho-corasick`                     |
| `--pattern-buffer-mb`     | int    | `64`       | Pattern buffer size (MB)                                                         |

For `tap voip`, `--sip-user` is an additional local restriction on completed SIP messages and their eligible call media; managed alternatives and signalling `all` cannot bypass it. See [tap VoIP selection](../part3-distributed/tap.md#voip-tap-voip) and [configuration precedence](config-reference.md#tap--tap-node).

Use `--tcp-sip-idle-timeout` to set the live TCP SIP reader timeout after data arrives. An explicit zero selects the 120-second default. [Tap VoIP settings](../part3-distributed/tap.md#voip-tap-voip).

`--tcp-max-streams` also uses `voip.max_streams` in configuration. A positive
value intentionally discards SIP data for rejected new or restarted streams.
Discarded connections can still occupy reassembly pool entries until they
close or are flushed. This does not cap total process memory.

---

### `lc tap dns` {#lc-tap-dns}

DNS-specific standalone capture with tunneling detection.

<!-- i18n:skip -->

```
lc tap dns [flags]
```

Inherits all `lc tap` flags, plus:

| Flag                    | Type     | Default | Description                                   |
| ----------------------- | -------- | ------- | --------------------------------------------- |
| `--dns-port`            | string   | `53`    | DNS port(s) to monitor                        |
| `--domain`              | string   |         | Filter by domain pattern                      |
| `--domains-file`        | string   |         | File containing domain patterns               |
| `--detect-tunneling`    | bool     | `true`  | Enable DNS tunneling detection                |
| `--udp-only`            | bool     | `false` | Capture UDP DNS only                          |
| `--tunneling-command`   | string   |         | Command to execute when tunneling is detected |
| `--tunneling-threshold` | float    | `0.7`   | DNS tunneling score threshold                 |
| `--tunneling-debounce`  | duration | `5m`    | Minimum time between alerts per domain        |

---

### `lc tap http` {#lc-tap-http}

HTTP-specific standalone capture.

<!-- i18n:skip -->

```
lc tap http [flags]
```

Inherits all `lc tap` flags, plus `--http-port`, `--host`, `--path`, `--method`, `--status`, `--user-agent`, `--content-type`, pattern file flags, `--capture-body`, `--max-body-size`, `--http-buffer-bytes`, `--http-max-sessions` and `--http-max-header-bytes`. Nonempty `--tls-keylog` and `--tls-keylog-pipe` settings are rejected; tap HTTP does not decrypt HTTPS. See [tap HTTP configuration](../part3-distributed/tap.md#http-tap-http).

---

### `lc tap tls` {#lc-tap-tls}

TLS-specific standalone capture.

<!-- i18n:skip -->

```
lc tap tls [flags]
```

Inherits all `lc tap` flags, plus:

| Flag         | Type   | Default | Description                  |
| ------------ | ------ | ------- | ---------------------------- |
| `--tls-port` | string | `443`   | TLS port(s) to monitor       |
| `--sni`      | string |         | Filter by SNI pattern        |
| `--sni-file` | string |         | File containing SNI patterns |

---

### `lc tap email` {#lc-tap-email}

Native plaintext SMTP, POP3 and IMAP standalone packet capture; `all` is the default. Ports default to SMTP `25,587`, IMAP `143` and POP3 `110`. Implicit TLS ports `465`, `993` and `995` are rejected; successful STARTTLS/STLS ends plaintext content interpretation.

<!-- i18n:skip -->

```
lc tap email [flags]
```

Inherits all `lc tap` flags, plus protocol and port flags, completed address/sender/recipient/subject filters, pattern file flags, `--mailbox`, `--command`, `--capture-body`, `--max-body-size`, and `--keywords-file`. Mailbox and command filters require `imap` or `all` and select completed IMAP `FETCH`/`APPEND` messages; POP3 command filtering is unsupported. Native body previews are opt-in for every protocol, with a `65536`-byte default (`0` selects that default). SMTP and `all` additionally enforce the existing 1 MiB canonical preview envelope. Canonical email events and file analysis remain SMTP-only. See [tap email](../part3-distributed/tap.md#email-tap-email) for original-packet selection, replay, preview bounds and configuration.

---

### `lc tap radius` {#lc-tap-radius}

Standalone RADIUS capture with processor outputs, including PCAP, structured
logs, and remote TUI display.

<!-- i18n:skip -->

```
lc tap radius [flags]
```

Inherits all `lc tap` flags and adds the
[shared RADIUS flags](../part5-advanced/radius.md#shared-flags-and-configuration).
LI builds can independently enable authorized format-11 X2 delivery.

---

### `lc hunt` {#lc-hunt}

Hunter node for distributed edge capture. Captures packets and forwards them to a processor node via gRPC.

<!-- i18n:skip -->

```
lc hunt [flags]
```

| Flag                              | Short | Type     | Default                         | Description                                                        |
| --------------------------------- | ----- | -------- | ------------------------------- | ------------------------------------------------------------------ |
| `--processor`                     | `-P`  | string   |                                 | Single processor address; use this or `--processors`               |
| `--processors`                    |       | strings  |                                 | Ordered processor candidate addresses                              |
| `--processor-attempt-timeout`     |       | duration | `10s`                           | Deadline for each processor setup attempt                          |
| `--processor-reconnect-attempts`  |       | int      | `1`                             | Active processor retries; `0` advances immediately                 |
| `--shutdown-drain-timeout-ms`     |       | int      | `5000`                          | Accepted-output drain budget in milliseconds                       |
| `--shutdown-timeout-ms`           |       | int      | `10000`                         | Total shutdown budget in milliseconds, including cleanup           |
| `--forward-mode`                  |       | string   | `packets`                       | Upstream representation: `packets` or `events`                     |
| `--event-fallback-to-packets`     |       | bool     | `false`                         | Permit fallback only in unbound `memory-only` event mode           |
| `--event-delivery-profile`        |       | string   | `reliable`                      | `reliable` or `memory-only` event delivery                         |
| `--event-destination-id`          |       | string   |                                 | Logical immediate receiver for event custody                       |
| `--event-trusted-cert`            |       | string   |                                 | PEM certificate pinning the receiver leaf public key               |
| `--destination-access`            |       | string   | `enabled`                       | Reliable raw destination: `enabled` or `blocked`; explicit enable requires a fresh signed grant |
| `--event-destination-access`      |       | string   | `enabled`                       | `enabled` or `blocked`; explicit enable requires authenticated Open |
| `--event-spool-dir`               |       | string   | `/var/tmp/lippycat-event-spool` | Recoverable event spool                                            |
| `--event-spool-max-bytes`         |       | uint     | `1073741824`                    | Spool byte limit (0 = unlimited)                                   |
| `--event-spool-max-age`           |       | duration | `24h`                           | Spool age limit (0 = unlimited)                                    |
| `--event-spool-exhaustion-policy` |       | string   | `drop_oldest`                   | `drop_oldest` or `drop_new`                                        |
| `--api-key`                       |       | string   |                                 | Optional processor API key; requires TLS                           |
| `--id`                            | `-I`  | string   |                                 | Hunter identifier                                                  |
| `--interface`                     | `-i`  | string   | `any`                           | Network interface(s) to capture on                                 |
| `--filter`                        | `-f`  | string   |                                 | BPF filter expression                                              |
| `--promisc`                       | `-p`  | bool     | `false`                         | Enable promiscuous mode                                            |
| `--buffer-size`                   | `-b`  | int      | `10000`                         | Internal packet buffer size                                        |
| `--sip-buffer-size`               |       | int      | `0`                             | SIP priority size; 0 automatically matches `--buffer-size`         |
| `--capture-payload-bytes` | | uint64 | `67108864` | Shared byte limit for retained capture input |
| `--batch-size`                    |       | int      | `64`                            | Packets per batch                                                  |
| `--batch-timeout`                 |       | int      | `100`                           | Maximum batch wait time in milliseconds                            |
| `--slow-interval-ms`              |       | int      | `100`                           | Minimum SLOW data admission spacing in milliseconds                |
| `--batch-queue-size`              |       | int      | `1000`                          | Batch queue depth (0 defaults to 1000)                             |
| `--pcap-buffer-size`              |       | int      | `16777216`                      | PCAP kernel buffer size (bytes)                                    |
| `--snaplen`                       |       | int      | `262144`                        | Captured bytes per packet, `1..1048576`; unsupported requests fail |
| `--disk-buffer`                   |       | bool     | `false`                         | Enable disk-based buffer for backpressure                          |
| `--disk-buffer-dir`               |       | string   |                                 | Directory for disk buffer files                                    |
| `--disk-buffer-max-mb`            |       | int      | `1024`                          | Disk buffer limit (binary MiB; 0 selects 1024)                     |
| `--enable-voip-filter`            |       | bool     | `false`                         | Enable VoIP packet filtering                                       |
| `--gpu-backend`                   | `-g`  | string   | `auto`                          | GPU backend                                                        |
| `--gpu-batch-size`                |       | int      | `100`                           | Packets per GPU batch                                              |
| `--no-filter-policy`              |       | string   | `deny`                          | Behavior when no filters exist: `allow` or `deny`                  |
| `--debug-listen`                  |       | string   |                                 | Enable pprof listener, loopback-only by default                    |
| `--debug-allow-non-loopback`      |       | bool     | `false`                         | Permit pprof listener on non-loopback addresses                    |
| `--insecure`                      |       | bool     | `false`                         | Disable TLS                                                        |

Plus [TLS Client Flags](#tls-client-flags) (`--tls-ca`, `--tls-cert`, `--tls-key`, `--tls-skip-verify`).

See [Hunter Resource Settings](config-reference.md#hunter-resource-settings) for strict syntax, source precedence, bounds, and automatic values.

See [Chapter 7: Edge Capture with `lc hunt`](../part3-distributed/hunt.md).

---

### `lc hunt voip` {#lc-hunt-voip}

VoIP-specific hunter with SIP/RTP call filtering and buffering.

<!-- i18n:skip -->

```
lc hunt voip [flags]
```

Inherits all `lc hunt` flags, plus:

| Flag                     | Short | Type     | Default | Description                                                                      |
| ------------------------ | ----- | -------- | ------- | -------------------------------------------------------------------------------- |
| `--sip-port`             | `-S`  | string   |         | Optional SIP port restriction, comma-separated                                   |
| `--rtp-port-range`       | `-R`  | string   |         | RTP port range                                                                   |
| `--pattern-algorithm`    |       | string   | `auto`  | Pattern matching: `auto`, `linear`, `aho-corasick`                               |
| `--pattern-buffer-mb`    |       | int      | `64`    | Unsupported in hunter; every explicit value is rejected, including `64`                                                         |
| `--tcp-sip-idle-timeout` |       | duration |         | Idle timeout for SIP TCP connections                                             |
| `--tcp-max-streams`      |       | int      | `0`     | Active buffered TCP SIP connection cap (both directions per slot; 0 = unlimited) |

Use `--udp-only` (`-U`) to capture UDP SIP and RTP. Live capture on named native Ethernet interfaces and file replay can also produce TCP SIP connection summaries from complete selected originals with `--forward-mode events`. Use `--sip-port` and `--rtp-port-range` to narrow capture.

Use `--preserve-fragment-originals` to send physical contributors to a compatible processor during [live VoIP capture](../part3-distributed/hunt.md#preserve-live-ip-fragments) or [finite VoIP packet replay](../part3-distributed/hunt.md#ordered-file-input). Both support best-effort delivery over direct connections and compatible packet relays with verified mutual TLS. For reliable capture or replay through authenticated relays, use `--packet-delivery-profile reliable`, `--packet-ack-scope=central` and a compatible central processor with durable custody.

`--tcp-max-streams` also uses `voip.max_streams` in configuration. A positive
value intentionally discards SIP data for rejected new or restarted streams.
Discarded connections can still occupy reassembly pool entries until they
close or are flushed. This does not cap total process memory.

---

### `lc hunt dns` {#lc-hunt-dns}

DNS-specific hunter with domain filtering.

<!-- i18n:skip -->

```
lc hunt dns [flags]
```

Inherits all `lc hunt` flags, plus:

| Flag         | Type   | Default | Description            |
| ------------ | ------ | ------- | ---------------------- |
| `--dns-port` | string | `53`    | DNS port(s) to monitor |
| `--udp-only` | bool   | `false` | Capture UDP only       |

---

### `lc hunt http` {#lc-hunt-http}

HTTP-specific hunter with edge filtering.

<!-- i18n:skip -->

```
lc hunt http [flags]
```

Inherits all `lc hunt` flags, plus:

| Flag                | Type   | Default                  | Description               |
| ------------------- | ------ | ------------------------ | ------------------------- |
| `--http-port`       | string | `80,8080,8000,3000,8888` | HTTP port(s) to monitor   |
| `--host`            | string |                          | Host patterns             |
| `--path`            | string |                          | Path patterns             |
| `--method`          | string |                          | HTTP methods              |
| `--status`          | string |                          | Status codes              |
| `--keywords`        | string |                          | Body/URL keywords         |
| `--capture-body`    | bool   | `false`                  | Enable body capture       |
| `--max-body-size`   | int    | `65536`                  | Maximum body capture size |
| `--tls-keylog`      | string |                          | Nonempty value rejected   |
| `--tls-keylog-pipe` | string |                          | Nonempty value rejected   |

---

### `lc hunt tls` {#lc-hunt-tls}

TLS-specific hunter.

<!-- i18n:skip -->

```
lc hunt tls [flags]
```

Inherits all `lc hunt` flags, plus:

| Flag         | Type   | Default | Description            |
| ------------ | ------ | ------- | ---------------------- |
| `--tls-port` | string | `443`   | TLS port(s) to monitor |

---

### `lc hunt email` {#lc-hunt-email}

Hunter email packet mode supports plaintext `smtp`, `pop3`, `imap` and `all`. SMTP remains the default with ports `25,587`; POP3 defaults to `110` and IMAP to `143`. Combined mode requires disjoint server ports and shares one aggregate mail buffer, worker budget and observation clock across all three protocols.

IMAP packet mode selects one complete, unambiguous `FETCH` full-message/header literal with captured closing syntax, or one checked `APPEND` message literal, only after its matching captured tagged `OK`. FETCH requires one positive 32-bit message number; `UID FETCH` requires the matching captured UID before the literal. Only a standalone full-message or header section is supported; ranges, sets, partial sections, multiple messages and extra requested attributes remain unavailable. Address and subject selectors use the same decoded header rules as POP3. Failed, incomplete, unsolicited or competing content cannot supply message-field matches. Captured successful `SELECT`/`EXAMINE` establishes mailbox context; mailbox atoms and quoted strings are supported, while mailbox literals remain unavailable. Pending or failed selection clears the prior mailbox context. Unavailable mailbox or command fields cannot match a local positive predicate. The command predicate uses `FETCH` (including `UID FETCH`) or `APPEND`. AUTH continuations remain control traffic. Successful `STARTTLS` ends plaintext interpretation in both directions.

Implicit TLS ports `465`, `993` and `995` are rejected. POP3, IMAP and `all` support packet forwarding only; event mode fails before startup. Local `--mailbox` and `--command` glob filters require `imap` or `all` and apply to completed IMAP messages. SMTP STARTTLS, POP3 STLS and IMAP STARTTLS ciphertext cannot satisfy plaintext content filters.

<!-- i18n:skip -->

```
lc hunt email [flags]
```

Inherits all `lc hunt` flags, plus:

| Flag              | Type   | Default   | Description                                                  |
| ----------------- | ------ | --------- | ------------------------------------------------------------ |
| `--protocol`      | string | `smtp`    | Plaintext `smtp`, `pop3`, `imap` or `all`                    |
| `--smtp-port`     | string | `25,587`  | SMTP ports                                                   |
| `--imap-port`     | string | `143`     | IMAP ports; requires `imap` or `all`                         |
| `--pop3-port`     | string | `110`     | POP3 ports; requires `pop3` or `all`                         |
| `--sender`        | string |           | Sender patterns                                              |
| `--recipient`     | string |           | Recipient patterns                                           |
| `--subject`       | string |           | Subject patterns                                             |
| `--mailbox`       | string |           | IMAP mailbox glob patterns; requires `imap` or `all`         |
| `--command`       | string |           | IMAP message-command glob patterns; requires `imap` or `all` |
| `--keywords`      | string |           | Body/subject keywords                                        |
| `--capture-body`  | bool   | `false`   | Enable body capture                                          |
| `--max-body-size` | int    | `65536`   | Maximum body capture size                                    |

---

### `lc hunt radius` {#lc-hunt-radius}

Capture selected RADIUS traffic at the edge and forward packets plus validated
observation and provenance metadata to a processor. Routine display and log
output use a credential-redacted projection.

<!-- i18n:skip -->

```
lc hunt radius [flags]
```

Inherits all `lc hunt` flags and adds the
[shared RADIUS flags](../part5-advanced/radius.md#shared-flags-and-configuration).

---

### `lc process` {#lc-process}

Processor node for central aggregation. Receives packets from hunters via gRPC, performs protocol analysis, writes PCAP files, and serves TUI clients.

<!-- i18n:skip -->

```
lc process [flags]
```

**Server**

| Flag                              | Short | Type   | Default       | Description                                                          |
| --------------------------------- | ----- | ------ | ------------- | -------------------------------------------------------------------- |
| `--listen`                        | `-l`  | string | `:55555`      | gRPC listen address                                                  |
| `--id`                            | `-I`  | string |               | Processor identifier                                                 |
| `--max-hunters`                   | `-m`  | int    | `100`         | Maximum connected hunters                                            |
| `--max-subscribers`               |       | int    | `100`         | Maximum TUI subscribers                                              |
| `--event-allow-sensitive-fields`  |       | bool   | `false`       | Permit authorized requests for sensitive HTTP, SMTP, and file fields |
| `--event-allow-file-metadata`     |       | bool   | `false`       | Permit authorized file-metadata requests; never file content         |
| `--event-ingress-profile`         |       | string | `memory-only` | Event acknowledgement profile: `memory-only` or `reliable`           |
| `--event-ingress-destination-id`  |       | string |               | Logical event custody identity served locally                        |
| `--event-ingress-wal-dir`         |       | string |               | Recoverable ingress WAL; required for reliable profile               |
| `--event-ingress-wal-max-bytes`   |       | int64  | `1073741824`  | Maximum event-ingress WAL size                                       |
| `--event-ingress-max-batch-bytes` |       | int    | `4194304`     | Maximum accepted event batch size                                    |
| `--insecure`                      |       | bool   | `false`       | Disable TLS                                                          |
| `--api-key-auth`                  |       | bool   | `false`       | Enable API key authentication                                        |
| `--debug-listen`                  |       | string |               | Enable pprof listener, loopback-only by default                      |
| `--debug-allow-non-loopback`      |       | bool   | `false`       | Permit pprof listener on non-loopback addresses                      |

**Detection & Filtering**

| Flag                 | Short | Type   | Default | Description               |
| -------------------- | ----- | ------ | ------- | ------------------------- |
| `--enable-detection` | `-d`  | bool   | `true`  | Enable protocol detection |
| `--filter-file`      | `-f`  | string |         | Filter definition file    |

**Upstream Forwarding**

| Flag                              | Short | Type     | Default                                   | Description                                                     |
| --------------------------------- | ----- | -------- | ----------------------------------------- | --------------------------------------------------------------- |
| `--processor`                     | `-P`  | string   |                                           | Upstream processor for hierarchical topology                    |
| `--processors`                    |       | strings  |                                           | Ordered processor candidate addresses                           |
| `--processor-attempt-timeout`     |       | duration | `10s`                                     | Deadline for each processor setup attempt                       |
| `--processor-reconnect-attempts`  |       | int      | `1`                                       | Active processor retries; `0` advances immediately              |
| `--forward-mode`                  |       | string   | `packets`                                 | Upstream representation: `packets` or `events`                  |
| `--event-fallback-to-packets`     |       | bool     | `false`                                   | Permit fallback only in unbound `memory-only` event mode        |
| `--event-delivery-profile`        |       | string   | `reliable`                                | `reliable` or `memory-only` event delivery                      |
| `--event-destination-id`          |       | string   |                                           | Logical immediate receiver for event custody                    |
| `--event-trusted-cert`            |       | string   |                                           | PEM certificate pinning the receiver leaf public key            |
| `--event-spool-dir`               |       | string   | `/var/tmp/lippycat-processor-event-spool` | Recoverable upstream event spool                                |
| `--event-spool-max-bytes`         |       | uint     | `1073741824`                              | Spool byte limit (0 = unlimited)                                |
| `--event-spool-max-age`           |       | duration | `24h`                                     | Spool age limit (0 = unlimited)                                 |
| `--event-spool-exhaustion-policy` |       | string   | `drop_oldest`                             | `drop_oldest` or `drop_new`                                     |

**Statistics**

| Flag      | Short | Type | Default | Description                  |
| --------- | ----- | ---- | ------- | ---------------------------- |
| `--stats` | `-s`  | bool | `true`  | Enable statistics collection |

**TLS Key Logging**

| Flag               | Type   | Default | Description                                  |
| ------------------ | ------ | ------- | -------------------------------------------- |
| `--tls-keylog-dir` | string |         | Directory for TLS key log files from hunters |

Plus [PCAP Output Flags](#pcap-output-flags), [TLS Server Flags](#tls-server-flags),
[Virtual Interface Flags](#virtual-interface-flags), [Structured Protocol Log Flags](#structured-protocol-log-flags),
and [LI Flags](#li-flags).

See [Chapter 8: Central Aggregation with `lc process`](../part3-distributed/process.md).

---

### `lc watch` {#lc-watch}

Interactive terminal UI for monitoring packet capture. Defaults to live mode if no subcommand is specified.

<!-- i18n:skip -->

```
lc watch [subcommand] [flags]
```

**Persistent flags** (inherited by all subcommands):

| Flag            | Type | Default | Description                  |
| --------------- | ---- | ------- | ---------------------------- |
| `--buffer-size` | int  | `10000` | TUI packet buffer size       |
| `--max-calls`   | int  |         | Maximum displayed VoIP calls |

Plus [TLS Client Flags](#tls-client-flags).

See [Chapter 5: Interactive Capture with `lc watch`](../part2-local-capture/watch-local.md).

---

### `lc watch live` {#lc-watch-live}

Live packet capture in the TUI. Requires elevated privileges.

<!-- i18n:skip -->

```
lc watch live [flags]
```

| Flag               | Short | Type   | Default | Description                     |
| ------------------ | ----- | ------ | ------- | ------------------------------- |
| `--interface`      | `-i`  | string | `any`   | Network interface to capture on |
| `--filter`         | `-f`  | string |         | BPF filter expression           |
| `--promiscuous`    | `-p`  | bool   | `false` | Enable promiscuous mode         |
| `--enable-gpu`     |       | bool   | `false` | Enable GPU acceleration         |
| `--gpu-backend`    |       | string |         | GPU backend                     |
| `--gpu-batch-size` |       | int    |         | Packets per GPU batch           |

---

### `lc watch file` {#lc-watch-file}

Analyze PCAP files in the TUI. Accepts one or more PCAP files (merged display).

<!-- i18n:skip -->

```
lc watch file <file> [file...] [flags]
```

| Flag           | Type   | Default | Description                     |
| -------------- | ------ | ------- | ------------------------------- |
| `--tls-keylog` | string |         | TLS key log file for decryption |

---

### `lc watch remote` {#lc-watch-remote}

Monitor remote processor nodes in the TUI. Connects via gRPC.

<!-- i18n:skip -->

```
lc watch remote [flags]
```

| Flag           | Short | Type   | Default | Description                                       |
| -------------- | ----- | ------ | ------- | ------------------------------------------------- |
| `--processor`  | `-P`  | string |         | Processor address (host:port) to connect directly |
| `--nodes-file` | `-n`  | string |         | YAML file listing remote nodes                    |
| `--insecure`   |       | bool   | `false` | Disable TLS                                       |

See [Chapter 11: Remote TUI Monitoring](../part4-administration/watch-remote.md).

---

### `lc list interfaces` {#lc-list-interfaces}

List available network interfaces with their addresses and status.

<!-- i18n:skip -->

```
lc list interfaces
```

| Flag      | Type | Default | Description                                                      |
| --------- | ---- | ------- | ---------------------------------------------------------------- |
| `--all`   | bool | `false` | Include bridges, virtual interfaces, and special capture sources |
| `--names` | bool | `false` | Output one interface name per line                               |
| `--json`  | bool | `false` | Output interface metadata as JSON                                |
| `--check` | bool | `false` | Test capture access on displayed network interfaces              |

The table shows `NAME`, `TYPE`, `STATE`, `ADDRESSES`, and `NOTES`; long address lists wrap onto continuation lines. Loopback, tunnels, down interfaces, and unknown network interfaces remain visible; `any` appears only when provided by pcap. Default-route interfaces remain visible even if their type would otherwise be hidden. Linux supplies OS-based types, operational state, and IPv4/IPv6 default-route hints from the main routing table; these hints do not evaluate policy routing. Other systems use available metadata with unknown fallbacks.

`--names` cannot be combined with `--json` or `--check`. JSON contains an `interfaces` array with `name`, `type`, `state`, and `default_route`, plus optional `description` and `addresses`. Address entries contain `ip` and an optional `prefix_len`. The top-level result also includes `hidden_count` and optional `warnings`.

Listing does not test capture permissions. `--check` opens displayed network interfaces without promiscuous mode and closes them without reading packets. Special capture sources are skipped. It adds `CAPTURE` results (`available`, `unavailable`, `skipped`) and failure details in `NOTES`; JSON uses `capture_access` and optional `capture_error`. Per-interface access failures do not fail the command. Enumeration failures exit nonzero and write diagnostics to stderr, using a JSON error object with `--json`.

See [Listing interfaces](../part4-administration/cli-admin.md#list-interfaces).

---

### `lc list filters` {#lc-list-filters}

List active filters on a processor node.

<!-- i18n:skip -->

```
lc list filters [flags]
```

| Flag          | Short | Type   | Default | Description         |
| ------------- | ----- | ------ | ------- | ------------------- |
| `--processor` | `-P`  | string |         | Processor address   |
| `--hunter`    |       | string |         | Filter by hunter ID |

Plus [TLS Client Flags](#tls-client-flags) and `--insecure`.

See [Chapter 10: CLI Administration](../part4-administration/cli-admin.md).

---

### `lc list hunters` {#lc-list-hunters}

List connected hunters on a processor node.

<!-- i18n:skip -->

```
lc list hunters [flags]
```

| Flag          | Short | Type   | Default | Description       |
| ------------- | ----- | ------ | ------- | ----------------- |
| `--processor` | `-P`  | string |         | Processor address |

Plus [TLS Client Flags](#tls-client-flags) and `--insecure`.

See [Chapter 10: CLI Administration](../part4-administration/cli-admin.md).

---

### `lc show status` {#lc-show-status}

Display processor node status.

On a processor that owns a reliable raw-packet custody store, `lc show status` includes `raw_packets.receiver`. Compare counters only for the same processor and `counter_epoch`. Opening the store starts a new epoch. Version 1 reports measured zeros explicitly. Older peers and processors without a terminal store omit the block.

`committed_packet_products` counts products at their first durable commit within the receiver epoch. The count advances before the processing checkpoint and still includes the commit if its receipt is lost. After a restart, the new epoch starts at zero while recovered records can still contribute to processing checkpoints. `committed_saturated` marks the count as a lower bound. Older receivers omit these two fields.

`checkpointed_packet_products` counts packet products after the receiver records successful processing, including recovered work. `duplicate_packet_products` counts the packet products in each already committed batch received again. `late_packet_observations` counts observations that precede the watermark for their source, session and capture epoch. A retry can count an observation again. Each counter has its own overflow marker (`checkpointed_saturated`, `duplicates_saturated` or `late_saturated`). Once true, the corresponding value is a lower bound for that epoch. Hunter sender attempts and acknowledgments remain under `stats.raw_packets.delivery` in `lc show hunter`.

<!-- i18n:skip -->

```
lc show status [flags]
```

| Flag          | Short | Type   | Default      | Description       |
| ------------- | ----- | ------ | ------------ | ----------------- |
| `--processor` | `-P`  | string | **required** | Processor address |

Plus [TLS Client Flags](#tls-client-flags) and `--insecure`.

---

### `lc show hunter` {#lc-show-hunter}

Display details for a specific hunter.

<!-- i18n:skip -->

```
lc show hunter [flags]
```

| Flag          | Short | Type   | Default      | Description          |
| ------------- | ----- | ------ | ------------ | -------------------- |
| `--processor` | `-P`  | string | **required** | Processor address    |
| `--id`        |       | string | **required** | Hunter ID to display |

Plus [TLS Client Flags](#tls-client-flags) and `--insecure`.

---

### `lc show topology` {#lc-show-topology}

Display the distributed topology (hunters, processors, connections).

<!-- i18n:skip -->

```
lc show topology [flags]
```

| Flag          | Short | Type   | Default      | Description       |
| ------------- | ----- | ------ | ------------ | ----------------- |
| `--processor` | `-P`  | string | **required** | Processor address |

Plus [TLS Client Flags](#tls-client-flags) and `--insecure`.

---

### `lc show filter` {#lc-show-filter}

Display details of a specific filter.

<!-- i18n:skip -->

```
lc show filter [flags]
```

| Flag          | Short | Type   | Default      | Description          |
| ------------- | ----- | ------ | ------------ | -------------------- |
| `--processor` | `-P`  | string | **required** | Processor address    |
| `--id`        |       | string |              | Filter ID to display |

Plus [TLS Client Flags](#tls-client-flags) and `--insecure`.

---

### `lc show config` {#lc-show-config}

`show config` prints a local JSON settings map with inline credentials replaced by `[REDACTED]`. API-key records and credential subtrees are redacted before serialization; key file paths and public key IDs remain visible. The live configuration is not changed.

<!-- i18n:skip -->

```
lc show config
```

The version 1 report from `show config --effective --source live` includes requested and effective values, units, source, scope and applicability. Use `--source offline` to inspect `hunter.offline.repeat_count` (total passes, default `1`) and `hunter.offline.pace` (timestamp pacing, default `false`). Both show a null effective value for live capture. Disabled disk capacity is inactive, and live capture settings are inapplicable offline.

The effective report shows `hunter.filter_policy.mode` for live and offline capture. Its value is `processor` for processor-owned filters or `shared` for a signed shared policy.

Use `--protocol voip` with `--effective` to include buffered TCP SIP connection limits and the live reader idle timeout. `--protocol common` is the default. The report also shows configured SIP ports as integers and each RTP restriction as an inclusive pair of ports. An empty list means the operator supplied no restriction for that setting.

Use `--protocol email` with `--effective` to include SMTP, IMAP and POP3 server ports and the SMTP or POP3 body preview settings.

Use `--protocol dns` or `--protocol tls` with `--effective` to include the dedicated DNS or TLS server ports. The DNS context also shows transport and retention settings.

Use `--protocol http` with `--effective` to include HTTP server ports and the session limit.

Use `--protocol radius` with `--effective` to include RADIUS UDP capture ports and transaction association limits.

The report shows three independent detector limits for live and offline capture. `detector.max_flows` counts flows, `detector.max_cache_entries` counts cached results, and `detector.max_sip_ip_pairs` counts SIP endpoint pairs.

For live capture and file replay, `hunter.forward_mode` selects `packets` (the default) or `events` before processor negotiation. In packet mode, `hunter.packets.delivery_profile` selects `best_effort` (the default) or `reliable`. In event mode, `hunter.events.delivery_profile` selects `reliable` (the default) or `memory_only`. The report preserves the requested spelling. For example, a request for `MEMORY-ONLY` appears as `memory_only` when active. The unused profile shows `inactive`, its requested value and source, and a null effective value.

Both forwarding modes use `hunter.failover.attempt_timeout` to limit each processor connection attempt. The default request of `10s` appears as `10000000000` effective nanoseconds. After a disconnect, `hunter.failover.reconnect_attempts` sets how many times to retry the active processor before choosing another candidate. The default is `1`. Set it to `0` to skip that retry. The corresponding hunter flags are `--processor-attempt-timeout` and `--processor-reconnect-attempts`.

Each failed processor candidate has its own exponential retry delay. `hunter.failover.retry_initial` sets the initial delay (default `1s`) and `hunter.failover.retry_max` sets its ceiling (default `1m`). The initial value must be positive and at most the ceiling. The report shows each duration in nanoseconds. The scheduler adds jitter when choosing the actual delay. Configure these values in YAML or override them with `LIPPYCAT_HUNTER_FAILOVER_RETRY_INITIAL` and `LIPPYCAT_HUNTER_FAILOVER_RETRY_MAX`.

The `promiscuous` row shows whether the hunter requests promiscuous mode on each live capture handle. Its effective value is null for offline input. For both sources, `hunter.no_filter_policy` shows how the hunter handles a published policy with no applicable selectors. The default `deny` selects no packets. An explicit `allow` selects packets within the other capture and forwarding restrictions.

`hunter.events.spool.max_bytes` limits logical pending bytes in the hunter event spool. The default is `1073741824` bytes (1 GiB). An explicit `0` removes the total byte limit. `hunter.events.spool.max_age` limits how long batches may remain in the spool. Its requested value is a Go duration string and its effective value is an integer in nanoseconds. The default is `24h0m0s` (86400000000000 ns). An explicit `0s` disables age-based expiry.

Both rows report the source of the selected value. An explicit flag has highest priority, followed by the environment variable, the selected configuration file and the default. For live and offline input, both rows are `active` when event forwarding is configured, with reliable or memory-only delivery. With packet forwarding configured, both are `inactive` and show the requested value and its source with a null effective value. The report uses the configured mode before negotiation.

`hunter.events.spool.exhaustion_policy` controls which event batches the hunter drops when a spool limit is reached. `drop_oldest` (the default) removes the oldest retained batches to make room. `drop_new` rejects the incoming batch. The report preserves the requested spelling and shows the effective policy in lowercase. An explicit empty string selects `drop_oldest`. The policy applies to live and offline event forwarding with either `reliable` or `memory_only` delivery. Packet forwarding shows a null effective policy. Set it with `--event-spool-exhaustion-policy`, `LIPPYCAT_HUNTER_EVENTS_SPOOL_EXHAUSTION_POLICY` or the configuration file, in that order of precedence.

For reliable packet forwarding, the six limits under `hunter.packets.spool` apply to live capture and file replay. A requested `0` for `max_bytes` or `max_age` means unlimited. The report shows age as a Go duration and the effective value in nanoseconds. For `max_record_bytes`, zero selects 4 MiB. For `max_read_bytes`, zero selects the larger of 16 MiB and the effective record limit. For `max_records` and `max_loss_ranges`, zero selects 4096 each.

Use the configuration file or a `LIPPYCAT_HUNTER_PACKETS_SPOOL_` environment variable with the setting name in uppercase, such as `LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_RECORDS`. The environment takes precedence. Best-effort packet delivery and event forwarding show these rows as inactive with null effective values. Setting a packet spool limit explicitly requires reliable packet forwarding.

The effective view uses the same strict common-resource resolver as hunter startup. It does not query a running hunter or open capture devices, stores or listeners. Backend measurements remain unavailable before capture starts. A `viper` source means the public configuration API cannot determine whether the selected value came from a file, a programmatic override or a registered default. Protocol-specific resources and other roles are outside this view.

If configuration cannot be serialized safely, the command fails without printing its values.

---

### `lc set filter` {#lc-set-filter}

Create or update a filter on a processor node.

<!-- i18n:skip -->

```
lc set filter [flags]
```

| Flag                        | Short | Type    | Default      | Description                                      |
| --------------------------- | ----- | ------- | ------------ | ------------------------------------------------ |
| `--processor`               | `-P`  | string  | **required** | Processor address                                |
| `--id`                      |       | string  |              | Filter ID (auto-generated if omitted)            |
| `--type`                    | `-t`  | string  |              | Filter type                                      |
| `--pattern`                 |       | string  |              | Filter pattern                                   |
| `--description`             |       | string  |              | Human-readable description                       |
| `--enabled`                 |       | bool    | `true`       | Enable the filter                                |
| `--hunters`                 |       | strings |              | Target hunter IDs                                |
| `--file`                    | `-f`  | string  |              | YAML file for batch or structured RADIUS filters |
| `--revision`                |       | uint64  | `1`          | RADIUS filter revision                           |
| `--radius-mac-profile`      |       | string  |              | Subscriber MAC interpretation profile            |
| `--radius-operator-scope`   |       | string  |              | Operator/NAS deployment scope                    |
| `--radius-profile-revision` |       | string  |              | Deployment profile revision                      |
| `--radius-origin-node`      |       | string  |              | Restrict RADIUS scope to an origin node          |
| `--radius-source`           |       | string  |              | Restrict RADIUS scope to a capture source        |

Plus [TLS Client Flags](#tls-client-flags) and `--insecure`.

See [Chapter 10: CLI Administration](../part4-administration/cli-admin.md).

---

### `lc rm filter` {#lc-rm-filter}

Remove a filter from a processor node.

<!-- i18n:skip -->

```
lc rm filter [flags]
```

| Flag          | Short | Type   | Default      | Description               |
| ------------- | ----- | ------ | ------------ | ------------------------- |
| `--processor` | `-P`  | string | **required** | Processor address         |
| `--id`        |       | string |              | Filter ID to remove       |
| `--file`      | `-f`  | string |              | Load filter IDs from file |

Plus [TLS Client Flags](#tls-client-flags) and `--insecure`.

---

### `lc rm packet-spool` {#lc-rm-packet-spool}

Purge all retained raw sender payload offline. Stop and join its owner first. The command preserves storage identity and sequence history, and commits a fresh destination block plus exact loss coverage before deletion. It never acknowledges or enables delivery. See [offline spool purge](../part4-administration/cli-admin.md#offline-spool-purge) for failure handling, encrypted storage and receipt settlement.

<!-- i18n:skip -->

```
lc rm packet-spool [flags]
```

| Flag                 | Type         | Default      | Description                                         |
| -------------------- | ------------ | ------------ | --------------------------------------------------- |
| `--dir`              | string       | **required** | Existing raw sender spool directory.                |
| `--source-id`        | string       | **required** | Original hunter/source ID.                          |
| `--destination-id`   | string       | **required** | Original logical receipt destination.               |
| `--ack-scope`        | string       | `receiver`   | Original `receiver` or `central` receipt scope.     |
| `--protection`       | string       | **required** | Original `private` or `encrypted` protection mode.  |
| `--key-id`           | string       | Empty        | Active encryption key ID.                           |
| `--key-file`         | string       | Empty        | Private file containing the active raw 32-byte key. |
| `--read-key`         | string array | Empty        | Repeatable prior `id=path` key reference.           |
| `--max-bytes`        | uint64       | `0`          | Retained-byte validation bound; `0` is unlimited.   |
| `--max-record-bytes` | uint64       | `4194304`    | Per-record payload validation limit.                |
| `--max-read-bytes`   | uint64       | `0`          | Read bound; `0` selects the store default.          |
| `--max-records`      | integer      | `4096`       | Retained-record validation limit.                   |
| `--max-loss-ranges`  | integer      | `4096`       | Exact loss metadata limit.                          |

Encrypted protection requires `--key-id`, `--key-file` and any prior keys needed to read retained objects. Match the original configured limits. No `--max-age` option is provided: administrative open disables expiry. Missing, busy, uninitialized, unbound or incompatible stores are refused without initialization or migration.

---

### `lc rm event-spool` {#lc-rm-event-spool}

Purge a bound hunter event spool or a complete processor/tap upstream root offline. Stop and join its owner first. Direct child purge is refused; use `--upstream-root` for processor/tap storage. See [offline spool purge](../part4-administration/cli-admin.md#offline-spool-purge) for the shared-root block, separate child transactions and partial-failure recovery.

<!-- i18n:skip -->

```
lc rm event-spool [flags]
```

| Flag                 | Type    | Default      | Description                                                      |
| -------------------- | ------- | ------------ | ---------------------------------------------------------------- |
| `--dir`              | string  | **required** | Existing hunter event spool or complete upstream root.           |
| `--source-id`        | string  | Empty        | Required for a hunter spool; invalid with `--upstream-root`.     |
| `--destination-id`   | string  | **required** | Original logical event destination.                              |
| `--trusted-cert`     | string  | **required** | Single PEM certificate matching the retained authority SPKI pin. |
| `--max-record-bytes` | uint64  | `0`          | Record validation limit; `0` selects the store maximum.          |
| `--upstream-root`    | boolean | `false`      | Purge all producer sessions under an initialized upstream root.  |

This command preserves directories, bindings, identities, sequence history and prior exact losses. It commits a fresh operator block and exact loss coverage before removing payload; it never acknowledges delivery, enables a destination or promises secure erasure.

---

### `lc completion` {#lc-completion}

Generate shell completion scripts.

<!-- i18n:skip -->

```
lc completion [bash|zsh|fish|powershell]
```

No additional flags. Output the completion script to stdout; source it in your shell configuration.

**Examples:**

Bash:

<!-- i18n:skip -->

```bash
lc completion bash > ~/.local/share/bash-completion/completions/lc
```

Zsh:

<!-- i18n:skip -->

```bash
lc completion zsh > "${fpath[1]}/_lc"
```

Fish:

<!-- i18n:skip -->

```bash
lc completion fish > ~/.config/fish/completions/lc.fish
```

PowerShell:

<!-- i18n:skip -->

```bash
lc completion powershell > lc.ps1
```

---

## Environment Variables {#environment-variables}

| Variable              | Description                                                                                                              |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `LIPPYCAT_PRODUCTION` | Set to `true` to enforce TLS on all gRPC connections. Blocks the `--insecure` flag.                                      |
| `SSLKEYLOGFILE`       | Path to TLS key log file for decrypting captured TLS traffic. See [Chapter 12: Security](../part5-advanced/security.md). |

---

## Exit Codes {#exit-codes}

| Code | Meaning                                                   |
| ---- | --------------------------------------------------------- |
| `0`  | Success                                                   |
| `1`  | General error (runtime failure, connection refused, etc.) |
| `2`  | Usage error (invalid flags, missing required arguments)   |

### VoIP eBPF capture options {#voip-ebpf-capture-options}

These flags exist only on `lc hunt voip` and `lc tap voip`:

`--rtp-ebpf-shadow-sample-every` defaults to `1` and must be positive. It samples
approximately one in N frame identities using the same eligibility rule in the
kernel and userspace; identical copies share eligibility and every eligible copy
is counted. The option does not activate admission. Incomplete or ambiguous
evidence never proves parity for all traffic.

| Flag                        | Default   | Description                                         |
| --------------------------- | --------- | --------------------------------------------------- |
| `--rtp-ebpf`                | `false`   | Enable Linux socket-level selected-media admission. |
| `--rtp-ebpf-mode`           | `enforce` | `enforce` or `shadow`; does not enable the feature. |
| `--rtp-ebpf-failure-policy` | `open`    | Runtime update failure policy, `open` or `closed`.  |

With `--rtp-ebpf`, omit `--rtp-port-range` to learn RTP/RTCP endpoints from
selected calls' SDP. `--sip-port` is optional; set it to narrow signaling capture
(for example, `--sip-port 5060,5080`). An explicitly configured RTP range still
excludes learned media endpoints outside that range.

Enabling unavailable functionality is a startup error. Explicit `--filter`,
`--sip-port`, `--udp-only`, and `--rtp-port-range` restrictions are retained;
generated default RTP ranges do not limit learned selected endpoints. See
[VoIP capture](../part5-advanced/voip.md#selective-media-capture-with-ebpf) and the
[configuration members](config-reference.md#voip-ebpf-media-admission).

## Failover and Offline Packet Stores {#failover-and-offline-packet-stores}

Hunter, tap and processor accept ordered `--processors` alternatives, `--processor-attempt-timeout` and `--processor-reconnect-attempts`. Hunter additionally accepts `--packet-delivery-profile` (best-effort by default) and `--packet-ack-scope` (receiver by default only inside reliable mode). See [Failover and Reliable Delivery](../part3-distributed/processor-failover.md#failover-and-reliable-delivery) for YAML identities, trust, storage limits and compatible receipt paths.

`lc set packet-spool` and `lc set packet-custody` explicitly initialize raw source/receiver stores offline, with required `--dir`, `--destination-id` and `--protection`; source initialization also requires `--source-id`. Encrypted initialization adds `--key-id`/`--key-file` and optional repeatable `--read-key`. `lc set policy-store --node hunter|processor|tap` reads the selected node's encrypted shared-policy configuration. These commands never reset existing evidence; runtime open never silently recreates a missing identity or usage ledger.
