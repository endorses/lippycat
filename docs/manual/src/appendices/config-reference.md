# Configuration Reference {#configuration-reference}

This appendix documents every configuration key in lippycat's YAML configuration file. All keys shown here correspond to the output of `lc show config`, which displays the active configuration (defaults merged with any config file and CLI overrides) in JSON format.

## Configuration File Locations {#configuration-file-locations}

lippycat selects a configuration file from the following locations, in order of priority:

1. Path specified with `-c` / `--config` flag (highest priority)
2. `~/.config/lippycat/config.yaml` (preferred)
3. `~/.config/lippycat.yaml` (XDG standard)
4. `~/.lippycat.yaml` (legacy)

An explicit `--config` path selects only that file. Otherwise, lippycat loads the first existing file in the list; missing automatic files are allowed. A selected file that cannot be read or parsed stops startup, without falling back or merging another file.

Here, `~` means the effective user's account home, resolved independently of `HOME` and `SUDO_USER`. Under `sudo`, automatic discovery therefore uses the effective account's home; use `--config` to select another account's file explicitly.

### Precedence Rules {#precedence-rules}

When the same setting is specified in multiple places, lippycat applies this precedence order (highest wins):

1. **CLI flags** — Always take priority over everything else
2. **Environment variables** — Override config file values (prefixed with `LIPPYCAT_`)
3. **Configuration file** — YAML values from the config file
4. **Defaults** — Built-in defaults shown in this reference

In YAML files, the root `voip`, `events`, `packets`, and `filter_policy` mappings are aliases of `hunter.voip`, `hunter.events`, `hunter.packets`, and `hunter.filter_policy`. Complementary nested settings merge recursively and are available under both spellings. Repeating a leaf is allowed only when its value and type agree; conflicting values or types, or a mapping paired with a scalar, stop startup. Diagnostics name the conflicting keys without printing their values.

Each family section must be a mapping. Explicit `null` leaves inside it still undergo the setting's normal validation. These aliases add no environment-variable names and do not apply to `http`/`hunter.http` or `processor` settings. Explicit CLI flags still override documented environment variables, then normalized file settings, then defaults.

Complementary sections can be split between the two spellings:

<!-- i18n:skip -->

```yaml
voip:
  max_streams: 1000
events:
  inventory:
    enabled: false
hunter:
  voip:
    udp_only: true
  events:
    delivery_profile: reliable
```

### Viewing Active Configuration {#viewing-active-configuration}

To see the full active configuration (with all sources merged):

<!-- i18n:skip -->

```bash
lc show config
```

This outputs JSON. To convert mentally to YAML paths, replace nesting with indentation (e.g., JSON `{"voip": {"sip_ports": "5060"}}` becomes `voip.sip_ports` or in YAML file format, `voip:` / `  sip_ports: "5060"`).

In `hunt`, inventory, DHCP, NTP, SSH and DNS analysis limits resolve from an explicit CLI flag, the documented `LIPPYCAT_EVENTS_*` environment variable, YAML, then the existing default. Counts and byte limits require positive decimal integers; durations require explicit units, with zero allowed only for DNS debounce. DNS thresholds must be finite numbers in `[0,1]`. YAML lists require string elements; flags and environment lists use CSV. An empty inventory CIDR list includes all eligible subjects, while malformed CIDRs, ports or selected values stop startup before debug listeners, capture or stores. In `hunt dns`, an explicitly supplied shared analysis-port list must agree with the dedicated capture/parser port list.

### Environment Variables {#environment-variables}

Configuration keys can be set via environment variables using the pattern `LIPPYCAT_<SECTION>_<KEY>`. Nested keys use underscores:

<!-- i18n:skip -->

```bash
export LIPPYCAT_VOIP_SIP_PORTS="5060,5061"
```

<!-- i18n:skip -->

```bash
export LIPPYCAT_PROCESSOR_LISTEN_ADDR=":55555"
```

The following setting enforces TLS encryption:

<!-- i18n:skip -->

```bash
export LIPPYCAT_PRODUCTION=true
```

### Transport Security Booleans {#transport-security-booleans}

Transport security switches for `hunt`, `tap`, `process`, and `watch remote` accept native YAML booleans or full `true`/`false` strings, case-insensitively and without surrounding whitespace. Numeric values, abbreviated forms, `on`/`off`, empty strings, `null`, and collections are rejected when selected. A bare boolean flag means `true`; explicit `--insecure=false`, `--tls-skip-verify=false`, or `--tls-client-auth=false` overrides lower-priority sources for the command that supports it.

| Command        | CLI flag            | YAML key                    | Environment variable                 |
| -------------- | ------------------- | --------------------------- | ------------------------------------ |
| `hunt`         | `--insecure`        | `hunter.insecure`           | `LIPPYCAT_HUNTER_INSECURE`           |
| `hunt`         | `--tls-skip-verify` | `hunter.tls.skip_verify`    | `LIPPYCAT_HUNTER_TLS_SKIP_VERIFY`    |
| `tap`          | `--insecure`        | `tap.insecure`              | `LIPPYCAT_TAP_INSECURE`              |
| `tap`          | `--tls-client-auth` | `tap.tls.client_auth`       | `LIPPYCAT_TAP_TLS_CLIENT_AUTH`       |
| `process`      | `--insecure`        | `processor.insecure`        | `LIPPYCAT_PROCESSOR_INSECURE`        |
| `process`      | `--tls-client-auth` | `processor.tls.client_auth` | `LIPPYCAT_PROCESSOR_TLS_CLIENT_AUTH` |
| `watch remote` | `--insecure`        | `watch.insecure`            | `LIPPYCAT_WATCH_INSECURE`            |
| `watch remote` | `--tls-skip-verify` | `watch.tls.skip_verify`     | `LIPPYCAT_WATCH_TLS_SKIP_VERIFY`     |

The same value and precedence rules apply to `watch remote`; validation runs before TUI construction.

These switches resolve explicit CLI flags, their documented environment variables, namespaced YAML, then defaults. The root YAML key `insecure` remains a file-only fallback when the role has no namespaced `insecure` entry. Identical valid root and namespaced values are allowed; opposite valid values stop startup even if a flag or environment variable would override them. An invalid lower-priority leaf can be overridden by a valid higher-priority source. Configuration-file and environment-value errors identify the setting without printing its value.

Hunter, tap, and processor startup validate these transport switches and production mode before debug listeners, capture, persistent stores, or output initialization. These strict boolean rules apply to the transport settings listed here; other boolean settings retain their existing validation.

---

## Managed Storage {#managed-storage}

Use `processor` or `tap` in place of `ROLE` below. All tap protocols use the same
settings. Filter mode is selected by effective LI enablement, independent of
whether the binary includes LI support.

| Key                                         | Default | Description                                                                                                         |
| ------------------------------------------- | ------- | ------------------------------------------------------------------------------------------------------------------- |
| `ROLE.filter_file`                          | Empty   | Explicit snapshot path; otherwise select `~/.config/lippycat/filters.yaml` or `filters.enc` according to mode.      |
| `ROLE.filter_store.mode`                    | `auto`  | `auto` selects YAML with LI disabled and encrypted with LI enabled; explicit `yaml` with LI enabled is invalid.     |
| `ROLE.filter_store.key_id`                  | Empty   | Active filter key ID; required in encrypted mode.                                                                   |
| `ROLE.filter_store.key_file`                | Empty   | Private raw 32-byte key file reference; encrypted mode only.                                                        |
| `ROLE.filter_store.read_keys`               | `[]`    | Up to four prior `id=path` references with distinct IDs and material.                                               |
| `ROLE.li.state_file`                        | Empty   | Encrypted administrative snapshot path; empty disables administrative persistence where replay does not require it. |
| `ROLE.li.state_key_id`                      | Empty   | Active administrative key ID.                                                                                       |
| `ROLE.li.state_key_file`                    | Empty   | Required with state persistence; independent private raw 32-byte key file.                                          |
| `ROLE.li.state_read_keys`                   | `[]`    | Up to four prior administrative `id=path` references.                                                               |
| `ROLE.li.delivery_x2_spool_key_id`          | Empty   | Active X2 key ID; empty preserves the existing key-file-only compatibility mode.                                    |
| `ROLE.li.delivery_x2_spool_legacy_key_id`   | Empty   | Explicit configured key ID for legacy records without embedded key IDs.                                             |
| `ROLE.li.delivery_x2_spool_read_keys`       | `[]`    | Up to four prior X2 `id=path` references.                                                                           |
| `ROLE.li.delivery_x3_spool_dir`             | Empty   | Enables independent encrypted X3 persistence; requires LI state and ADMF startup reconciliation.                    |
| `ROLE.li.delivery_x3_spool_max_bytes`       | `0`     | Explicit positive allocated disk budget, including pending and control reservations.                                |
| `ROLE.li.delivery_x3_spool_key_file`        | Empty   | Independently provisioned private raw 32-byte X3 key.                                                               |
| `ROLE.li.delivery_x3_spool_key_id`          | Empty   | Active X3 key ID.                                                                                                   |
| `ROLE.li.delivery_x3_spool_read_keys`       | `[]`    | At most four prior X3 `id=path` references.                                                                         |
| `ROLE.li.delivery_x3_max_age`               | `0`     | Original-admission retention duration; must be positive when X3 persistence is enabled.                             |
| `ROLE.li.delivery_x3_spool_replay_policy`   | `hold`  | Recovered X3 stays held for explicit authorization; `purge` durably discards it.                                    |
| `ROLE.li.delivery_x3_spool_replay_manifest` | Empty   | Private version-2 approval manifest for exact historical X3 records.                                                |
| `ROLE.li.delivery_x3_spool_export_manifest` | Empty   | Private export of held X3 identities for review.                                                                    |

LI settings require an LI build. Enabled encrypted stores must use independently
provisioned keys, including prior read keys. The existing
`ROLE.li.delivery_x2_spool_key_file` still refers to a raw 32-byte X2 key; key
references do not perform an offline rewrite.

CLI values override explicit role-prefixed environment values, which override
YAML, including empty values. For example,
`LIPPYCAT_PROCESSOR_FILTER_STORE_KEY_FILE` and
`LIPPYCAT_TAP_LI_STATE_KEY_FILE` set file references. Prior-key environment values
are one CSV record, while YAML uses a list of `id=path` strings. Raw key bytes do
not belong in configuration.

Stop the node to initialize or migrate encrypted snapshots; see
[managed storage commands](command-reference.md#managed-storage-flags). Missing or
invalid encrypted stores stop startup. YAML remains editable while stopped and
loads on restart; use management commands to change a running node's filters.
When both default filter files exist, choose the intended mode and explicit path.

## Global Settings {#global-settings}

These top-level keys apply to all commands.

| Key                | Type    | Default            | Description                                                                                                                                          |
| ------------------ | ------- | ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pcap_buffer_size` | integer | `16777216` (16 MB) | Kernel buffer size for packet capture in bytes. Larger values reduce packet drops under high load.                                                   |
| `sip_buffer_size`  | integer | `0`                | Generic live-capture SIP priority capacity. `0` automatically matches `packet_buffer_size`; positive values override it.                             |
| `pcap_timeout_ms`  | integer | `200`              | Configured libpcap read timeout in milliseconds. Hunter: strict unsigned decimal `0`–`2147483647`; `0` selects `200`. Canonical `LIPPYCAT_PCAP_TIMEOUT_MS` overrides legacy `PCAP_TIMEOUT_MS`, then YAML. Inapplicable to offline files; not an OS wakeup guarantee. Other capture callers retain their existing nonpositive default behavior.                                    |
| `promiscuous`      | boolean | `false`            | Enable promiscuous mode on capture interfaces. When true, the interface captures all traffic on the segment, not just traffic addressed to the host. |

---

## IP Fragment Retention {#ip-fragment-retention}

Hunt, tap, process, sniff and watch validate `ipv4_defrag` and `ipv6_defrag` before activation. Canonical environment values precede YAML; omitted keys select defaults. Counts require positive decimal integers and durations require positive Go duration strings. Explicit zero, negative, null, malformed or overflowing values are rejected. No dedicated command flags are provided. Typed embedding configurations retain zero-for-default behavior.

| Key | IPv4 default | IPv6 default | Unit |
| --- | --- | --- | --- |
| `max_datagrams` | `4096` | `4096` | Retained datagram slots, including IPv6 conflict barriers. |
| `max_fragments` | `16384` | `16384` | Retained fragment copies. |
| `max_payload_bytes` | `16777216` | `16777216` | Retained payload bytes, including IPv6 extension prefixes. |
| `max_fragments_per_datagram` | `128` | `8192` | Retained fragment copies per datagram. |
| `stale_age` | `30s` | `30s` | Idle duration; expiry occurs at the deadline before lookup. |
| `sweep_interval` | `5s` | Not configurable | IPv4 maintenance cadence; expiry does not wait for a sweep. |

Prefix keys with `ipv4_defrag.` or `ipv6_defrag.`. Environment names use `LIPPYCAT_IPV4_DEFRAG_` or `LIPPYCAT_IPV6_DEFRAG_` followed by the uppercase key, for example `LIPPYCAT_IPV6_DEFRAG_MAX_DATAGRAMS`. Cross-field constraints also apply: datagram and per-datagram fragment limits cannot exceed the fragment limit, protocol fragment-count bounds remain enforced, and payload capacity must fit a minimum fragment.

IPv4 and IPv6 each have a separate retention pool. All capture domains in one live activation, or all input files in one ordered pass, share that family’s datagram, fragment and payload limits. Each datagram keeps its own identity and fragment cap within its capture domain or file. Process memory also includes allocations outside these pools. Admission rejects incoming fragments at quota without evicting admitted work. See [Performance Optimization](../part5-advanced/performance.md#ipv4-fragment-reassembly) for duplicate, conflict, expiry and diagnostic meanings.

The shared capture loop includes `ipv4_rejection_reasons` and `ipv6_rejection_reasons` in its session heartbeats. Local Statistics shows both IP families, retained gauges and nonzero reasons. Each IP family reports one snapshot of its shared retention pool, including outcomes from retired scopes. Offline readers publish one final `Offline fragment diagnostics` log for each physical pass with fragment reassembly work, including failure or cancellation. Final counters include retired file readers; retained gauges are zero after cleanup, which does not count as expiry. Prepared index replay does not count fragment work again. Watch-file Statistics preserves this final global input summary across analysis revisions, independently of the current query. These diagnostics are separate from raw packet loss. Incoming fragments are rejected at capacity; configurable eviction remains unsupported.

Remote hunter and tap status carries version 1 fragment snapshots through management heartbeats and processor status/topology. An absent snapshot, unknown version/mode or empty capture epoch means unavailable; a qualified snapshot can report measured zero. The capture epoch belongs to the physical activation/pass and is independent of source counter epochs and connection replacement. Snapshots replace previous values; do not sum polls, topology copies, families or epochs. Mode `live` shows last-sampled owner state, including the final sample before retirement; it is not a freshness or readiness guarantee. Mode `offline_final` contains cumulative pass outcomes with retired zero gauges. Remote Statistics and Nodes show each hunter separately. Rejection saturation qualifies only rejected-attempt totals and reasons. Packet-batch status does not carry this breakdown, and the counters do not change flow control or raw packet loss.

## Protocol Detector Capacity {#protocol-detector-capacity}

These keys bound state retained by the protocol detector. Positive decimal
integers are required; zero, negative, null, fractional, malformed and overflowing
values are rejected before activation. Full flow/cache structures evict an oldest
10% batch (at least one entry); a full SIP-pair structure evicts the oldest pair.

| Key                          | Type    | Default  | Description                                                                                                                                        |
| ---------------------------- | ------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `detector.max_flows`         | integer | `100000` | Maximum active flow contexts. Lower values reduce memory and eviction-pause size but retain less stateful protocol history under high cardinality. |
| `detector.max_cache_entries` | integer | `100000` | Maximum cached detection results. Lower values reduce memory but cause more reclassification when the working set exceeds the cap.                 |
| `detector.max_sip_ip_pairs`  | integer | `100000` | Maximum SIP IP-pair associations. Evicts the oldest SIP observation when full.                                 |

The documented environment variables `LIPPYCAT_DETECTOR_MAX_FLOWS`, `LIPPYCAT_DETECTOR_MAX_CACHE_ENTRIES` and `LIPPYCAT_DETECTOR_MAX_SIP_IP_PAIRS` take precedence over YAML. Missing settings retain the established defaults. Limits are immutable for a detector lifetime; changing an initialized shared detector's limits is rejected rather than silently using earlier values.

See [Performance Optimization](../part5-advanced/performance.md#detector-capacity-and-retention)
for production tuning and telemetry interpretation.

---

## Structured Protocol Logging {#structured-protocol-logging}

These keys configure the optional normalized protocol logs for `sniff`,
`process`, and `tap`. Setting `logs.dir` enables the file sink. See
[Structured Protocol Logs](../part5-advanced/structured-protocol-logs.md) for
stream schemas, hierarchy behavior, rotation, and privacy guidance.

| Key                               | Type     | Default                                       | Description                                                                |
| --------------------------------- | -------- | --------------------------------------------- | -------------------------------------------------------------------------- |
| `events.queue_size`               | integer  | `20000`                                       | Capacity of the normalized protocol-event queue.                           |
| `events.drop_policy`              | string   | `"drop_new"`                                  | Overflow policy for normalized events.                                     |
| `logs.dir`                        | string   | `""`                                          | Structured-log directory; an empty value disables logging.                 |
| `logs.format`                     | string   | `"tsv"`                                       | Output encoding: `"tsv"` or `"json"` (JSONL).                              |
| `logs.streams`                    | list     | `[conn, dns, ssl, http, smtp, files, radius]` | Enabled log streams.                                                       |
| `logs.include_http_headers`       | boolean  | `false`                                       | Preserve full HTTP header maps in normalized events.                       |
| `logs.include_email_body_preview` | boolean  | `false`                                       | Permit potentially sensitive email body previews for file analysis.        |
| `logs.rotate_interval`            | duration | `"1h"`                                        | Periodic rotation interval; `0` disables periodic rotation.                |
| `logs.queue_size`                 | integer  | `10000`                                       | Capacity of each stream's output queue.                                    |
| `logs.emit_stage`                 | string   | `"terminal"`                                  | `process`/`tap`: `"terminal"`, `"all"`, or `"none"`.                       |
| `logs.post_rotate_command`        | string   | `""`                                          | Command after rotation; `%log%` expands to the safely quoted rotated path. |
| `files.extract`                   | boolean  | `false`                                       | Extract bounded HTTP and SMTP file content.                                |
| `files.extract_dir`               | string   | `""`                                          | Extraction directory; required when extraction is enabled.                 |
| `files.max_size`                  | integer  | `10485760`                                    | Maximum bytes analyzed or extracted per file.                              |
| `files.total_size`                | integer  | `104857600`                                   | Maximum bytes extracted over the process lifetime.                         |

Hunter resolves `logs.include_http_headers` from `LIPPYCAT_LOGS_INCLUDE_HTTP_HEADERS`, YAML and the existing `false` default, accepting only native booleans or complete `true`/`false` strings. Explicit false overrides a lower-priority true value. The checked decision is shared by registration, retained event-session policy, analysis and packet forwarding; changing global settings after construction cannot enable enrichment for that run. Typed callers use `hunter.Config.IncludeHTTPHeaders`, which defaults to false.

### Network Observation Settings {#network-observation-settings}

These shared settings apply to hunter, processor/tap, sniff, local/offline TUI,
and monitoring-client packet analysis independently of file logging. Inventory
is enabled by default; an empty CIDR list includes all observed eligible unicast
hosts and services. Set `events.inventory.enabled` to `false` to disable it.
Configured CIDRs optionally filter inventory subjects and classify connection
endpoints as local; an empty list does not mark every address as local. Per-scope
caps cannot exceed global caps; all state caps, retention windows, and association
timeouts must be positive.

| Key                                      | Default   | Meaning                                 |
| ---------------------------------------- | --------- | --------------------------------------- |
| `events.inventory.enabled`               | `true`    | Produce known-host/service observations |
| `events.inventory.local_cidrs`           | `[]`      | Optional IPv4/IPv6 subject filter       |
| `events.inventory.max_entries`           | `16384`   | Global inventory entry cap              |
| `events.inventory.max_bytes`             | `8388608` | Global accounted inventory byte cap     |
| `events.inventory.max_entries_per_scope` | `4096`    | Per-scope inventory entry cap           |
| `events.inventory.max_bytes_per_scope`   | `2097152` | Per-scope accounted inventory byte cap  |
| `events.inventory.retention`             | `24h`     | Inventory deduplication window       |
| `events.dhcp.max_entries`                | `4096`    | DHCP association entry cap              |
| `events.dhcp.max_bytes`                  | `4194304` | Accounted DHCP association byte cap     |
| `events.dhcp.timeout`                    | `2m`      | DHCP capture-time association timeout   |
| `events.ntp.max_entries`                 | `4096`    | NTP association entry cap               |
| `events.ntp.max_bytes`                   | `4194304` | Accounted NTP association byte cap      |
| `events.ntp.timeout`                     | `30s`     | NTP capture-time association timeout    |

The four optional stream names are `dhcp`, `ntp`, `known_hosts`, and
`known_services`; `logs.streams` keeps its existing seven-stream default. See
[DHCP, NTP, and local inventories](../part5-advanced/structured-protocol-logs.md#network-observations)
for record granularity, evidence, privacy, and bounded-state behavior.

---

## Protocol Capture Settings {#protocol-capture-settings}

These sections configure protocol-specific analysis. DNS, email, HTTP, and TLS
use the `lc sniff <protocol>` namespace shown below; RADIUS uses one shared
namespace across `sniff radius`, `hunt radius`, and `tap radius`. The settings
control ports, matching criteria, correlation, and optional content capture.

### `dns` — DNS Capture {#dns--dns-capture}

Used by `lc sniff dns`. See [CLI Capture with `lc sniff`](../part2-local-capture/sniff.md) for usage.

| Key                    | Type    | Default | Description                                                      |
| ---------------------- | ------- | ------- | ---------------------------------------------------------------- |
| `dns.ports`            | string  | `"53"`  | Comma-separated list of DNS ports to monitor.                    |
| `dns.udp_only`         | boolean | `false` | Only capture UDP DNS traffic (skip TCP DNS).                     |
| `dns.track_queries`    | boolean | `true`  | Track DNS query/response pairs for correlation.                  |
| `dns.detect_tunneling` | boolean | `true`  | Enable DNS tunneling detection heuristics.                       |
| `dns.domain_pattern`   | string  | `""`    | Regex pattern to filter by domain name. Empty means all domains. |
| `dns.domains_file`     | string  | `""`    | Path to file containing domain patterns (one per line).          |

### `email` — Email Capture {#email--email-capture}

Used by `lc sniff email`. Supports SMTP, IMAP, and POP3 protocols.

| Key                       | Type    | Default        | Description                                                |
| ------------------------- | ------- | -------------- | ---------------------------------------------------------- |
| `email.smtp_ports`        | string  | `"25,587,465"` | SMTP ports to monitor.                                     |
| `email.imap_ports`        | string  | `"143,993"`    | IMAP ports to monitor.                                     |
| `email.pop3_ports`        | string  | `"110,995"`    | POP3 ports to monitor.                                     |
| `email.protocol`          | string  | `"all"`        | Protocol filter: `"all"`, `"smtp"`, `"imap"`, or `"pop3"`. |
| `email.track_sessions`    | boolean | `true`         | Track email session state across packets.                  |
| `email.capture_body`      | boolean | `false`        | Capture email body content.                                |
| `email.max_body_size`     | integer | `65536`        | Maximum body capture size in bytes.                        |
| `email.sender_pattern`    | string  | `""`           | Regex pattern to filter by sender address.                 |
| `email.senders_file`      | string  | `""`           | Path to file containing sender patterns.                   |
| `email.recipient_pattern` | string  | `""`           | Regex pattern to filter by recipient address.              |
| `email.recipients_file`   | string  | `""`           | Path to file containing recipient patterns.                |
| `email.address_pattern`   | string  | `""`           | Regex pattern to match any address (sender or recipient).  |
| `email.addresses_file`    | string  | `""`           | Path to file containing address patterns.                  |
| `email.subject_pattern`   | string  | `""`           | Regex pattern to filter by subject line.                   |
| `email.subjects_file`     | string  | `""`           | Path to file containing subject patterns.                  |
| `email.command_pattern`   | string  | `""`           | Regex pattern to filter by SMTP/IMAP command.              |
| `email.mailbox_pattern`   | string  | `""`           | Regex pattern to filter by mailbox name.                   |
| `email.keywords_file`     | string  | `""`           | Path to file containing content keywords.                  |

### `http` — HTTP Capture {#http--http-capture}

Used by `lc sniff http`. Supports HTTP/1.x with optional TLS decryption.

| Key                         | Type    | Default                    | Description                                                                      |
| --------------------------- | ------- | -------------------------- | -------------------------------------------------------------------------------- |
| `http.ports`                | string  | `"80,8080,8000,3000,8888"` | HTTP ports to monitor.                                                           |
| `http.track_requests`       | boolean | `true`                     | Track HTTP request/response pairs.                                               |
| `http.capture_body`         | boolean | `false`                    | Capture HTTP body content.                                                       |
| `http.max_body_size`        | integer | `65536`                    | Maximum body capture size in bytes.                                              |
| `http.methods`              | string  | `""`                       | Comma-separated HTTP methods to filter (e.g., `"GET,POST"`). Empty means all.    |
| `http.status_codes`         | string  | `""`                       | Comma-separated status codes to filter (e.g., `"200,404,500"`). Empty means all. |
| `http.host_pattern`         | string  | `""`                       | Regex pattern to filter by Host header.                                          |
| `http.hosts_file`           | string  | `""`                       | Path to file containing host patterns.                                           |
| `http.path_pattern`         | string  | `""`                       | Regex pattern to filter by request path.                                         |
| `http.paths_file`           | string  | `""`                       | Path to file containing path patterns.                                           |
| `http.user_agent_pattern`   | string  | `""`                       | Regex pattern to filter by User-Agent header.                                    |
| `http.user_agents_file`     | string  | `""`                       | Path to file containing User-Agent patterns.                                     |
| `http.content_type_pattern` | string  | `""`                       | Regex pattern to filter by Content-Type header.                                  |
| `http.content_types_file`   | string  | `""`                       | Path to file containing Content-Type patterns.                                   |
| `http.keywords_file`        | string  | `""`                       | Path to file containing content keywords.                                        |
| `http.tls_keylog`           | string  | `""`                       | Path to TLS key log file (SSLKEYLOGFILE format) for decrypting HTTPS traffic.    |
| `http.tls_keylog_pipe`      | string  | `""`                       | Path to a named pipe for streaming TLS key log data.                             |

### `tls` — TLS Capture {#tls--tls-capture}

Used by `lc sniff tls`. Captures TLS handshakes and extracts fingerprints.

| Key                     | Type    | Default | Description                                              |
| ----------------------- | ------- | ------- | -------------------------------------------------------- |
| `tls.ports`             | string  | `"443"` | TLS ports to monitor.                                    |
| `tls.track_connections` | boolean | `true`  | Track TLS connection state.                              |
| `tls.sni_pattern`       | string  | `""`    | Regex pattern to filter by SNI (Server Name Indication). |
| `tls.sni_file`          | string  | `""`    | Path to file containing SNI patterns.                    |
| `tls.ja3`               | string  | `""`    | Comma-separated JA3 hashes to match.                     |
| `tls.ja3_file`          | string  | `""`    | Path to file containing JA3 hashes.                      |
| `tls.ja3s`              | string  | `""`    | Comma-separated JA3S (server) hashes to match.           |
| `tls.ja3s_file`         | string  | `""`    | Path to file containing JA3S hashes.                     |
| `tls.ja4`               | string  | `""`    | Comma-separated JA4 fingerprints to match.               |
| `tls.ja4_file`          | string  | `""`    | Path to file containing JA4 fingerprints.                |

### `radius` — RADIUS Capture {#radius--radius-capture}

RADIUS uses one shared configuration section across `sniff radius`,
`hunt radius`, and `tap radius`, rather than command-prefixed copies. See the
[complete flag/key/default table](../part5-advanced/radius.md#shared-flags-and-configuration)
and its YAML example. Environment keys use `LIPPYCAT_RADIUS_`, for example
`LIPPYCAT_RADIUS_OPERATOR_SCOPE=operator-a/nas-a` and
`LIPPYCAT_RADIUS_TRANSACTION_TIMEOUT=30s`. Extra capture ports supplement UDP
1812/1813; profiles select concrete attributes and never perform inventory
lookup.

LI-only RADIUS settings use the shared `li.radius` section and are documented in
the [POI setup](../part5-advanced/radius.md#tap-poi-and-mdf-setup).

---

## VoIP Engine Settings {#voip-engine-settings}

The `voip` section configures the core VoIP analysis engine used across all capture commands (`sniff voip`, `hunt voip`, `tap voip`). This is the most extensive configuration section, covering SIP/RTP analysis, TCP reassembly, GPU acceleration, and plugin management.

For TCP performance profile details, see [Performance Optimization](../part5-advanced/performance.md#tcp-performance-profiles).

### Core VoIP Settings {#core-voip-settings}

| Key                        | Type    | Default  | Description                                                                                                                                                               |
| -------------------------- | ------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `voip.sip_ports`           | string  | `""`     | Comma-separated SIP ports. Empty uses default detection.                                                                                                                  |
| `voip.rtp_port_ranges`     | string  | `""`     | RTP port ranges (e.g., `"10000-20000"`). Empty uses default detection.                                                                                                    |
| `voip.udp_only`            | boolean | `false`  | Restrict VoIP capture to UDP. For hunter event forwarding, set `hunter.voip.udp_only` to true. |
| `voip.pattern_algorithm`   | string  | `"auto"` | Hunter: strict string `"auto"`, `"linear"` or `"aho-corasick"`; `LIPPYCAT_VOIP_PATTERN_ALGORITHM` overrides YAML. Sniff and tap behavior is unchanged.                                                                                                    |
| `voip.pattern_buffer_mb`   | integer | `64`     | Hunter: every explicit value is unsupported, including `64`; omit the setting. The omitted legacy default does not enforce a memory bound. Sniff and tap behavior is unchanged.                                                                                                                         |
| `voip.max_filename_length` | integer | `100`    | Maximum length for generated PCAP filenames.                                                                                                                              |

### Call Management {#call-management}

| Key                                 | Type     | Default    | Description                                                                                |
| ----------------------------------- | -------- | ---------- | ------------------------------------------------------------------------------------------ |
| `voip.call_expiration_time`         | duration | `"5m"`     | Inactive-call timeout in the balanced VoIP profile. Other profiles set their own default. |
| `voip.call_id_detection_timeout`    | duration | `"30s"`    | Timeout for call ID detection from initial packet.                                         |
| `voip.janitor_cleanup_interval`     | duration | `"30s"`    | Interval for cleaning up expired calls and resources.                                      |
| `voip.max_goroutines`               | integer  | `1000`     | Advisory threshold for TCP stream processing goroutine warnings; does not enforce a limit. |
| `voip.log_goroutine_limit_interval` | duration | `"30s"`    | Interval for logging goroutine threshold warnings.                                         |

For live capture and file replay, `hunt voip` uses `voip.call_expiration_time` to expire inactive calls. This applies to packet and event forwarding, including UDP-only capture. Set a positive Go duration with a unit, such as `90s` or `5m`. The hunter rejects an explicit zero. `LIPPYCAT_VOIP_CALL_EXPIRATION_TIME` overrides the selected YAML value, which can also be written as `hunter.voip.call_expiration_time`. On omission, the hunter uses the active VoIP profile. The balanced profile uses `5m`.

Native `tap voip` uses `voip.call_expiration_time` for inactive call associations in live capture and file replay. Set a positive Go duration such as `90s`. `LIPPYCAT_VOIP_CALL_EXPIRATION_TIME` overrides the selected YAML value, which can also be written as `hunter.voip.call_expiration_time`. On omission, the native tap uses `30m`. This deadline is independent of the completion grace period and the per-call PCAP writer timeout.

### TCP Reassembly {#tcp-reassembly}

SIP parser and handoff retention limits default to `67108864` and `16777216` bytes. Configure `voip.sip_retained_payload_bytes` and `voip.sip_retained_metadata_bytes`, or `LIPPYCAT_VOIP_SIP_RETAINED_PAYLOAD_BYTES` and `LIPPYCAT_VOIP_SIP_RETAINED_METADATA_BYTES`. Environment values override YAML. Explicit values must be positive unsigned decimal integers; typed zero selects the defaults. The allowances are shared across capture domains, stream directions, shards and policy generations. Payload and metadata exhaustion are independent resource refusals; finite capture reports an error after draining accepted work. These settings are separate from stream counts, forwarding queues and the `voip.tcp_memory_limit` allocation alert and garbage collection threshold. They do not cap allocator overhead or process RSS. There are no dedicated CLI flags. SMS assembly and other protocol owners retain separate resource limits; these settings do not cap every capture allocation.

Native hunter and tap SIP-carried SMS assembly and transaction control also consume the shared SIP payload and metadata allowances. Their existing entry, group, segment, content and expiry limits remain additional bounds. Persistent decisions and multipart parts stay charged until retirement; assembled output and delivery callbacks hold independent reservations until their final use. A shared-quota refusal reports the payload or metadata cause without publishing a partially admitted result. These allowances still do not cover every protocol owner or allocator overhead.

These settings control TCP stream reassembly for SIP-over-TCP. The `tcp_performance_mode` sets sensible defaults for all TCP parameters — override individual settings only when needed.

`voip.max_streams` caps active buffered TCP SIP connections when positive;
both directions share one admission slot. The default of `0` is unlimited.
At the limit, new connections or fully idle rearm attempts are rejected and
their SIP data is discarded. Discarded connections can still occupy reassembly
pool entries until they close or are flushed, so this does not cap pool entries
or total process memory. `tap voip` and `hunt voip` reject negative values.

The TCP SIP connection limit is shared across all observation domains and reassembly shards in one capture run. Both directions use one slot. When the limit is reached, new connections are refused and can retry after an existing connection releases its slot.

| Key                              | Type     | Default              | Description                                                                                                                                                                                                                                    |
| -------------------------------- | -------- | -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `voip.tcp_performance_mode`      | string   | `"balanced"`         | `sniff voip` TCP profile: `"balanced"`, `"throughput"`, `"latency"`, or `"memory"`. `tap.voip.tcp_performance_mode` has tap-specific profile names. See [Performance Optimization](../part5-advanced/performance.md#tcp-performance-profiles). |
| `voip.max_tcp_buffers`           | integer  | `10000`              | Maximum TCP stream buffers.                                                                                                                                                                                                                    |
| `voip.max_streams`               | integer  | `0`                  | Maximum active buffered TCP SIP connections, both directions per slot; 0 = unlimited. At a positive limit, new connections or fully idle rearm attempts are rejected.                                                                          |
| `voip.tcp_memory_limit`          | integer  | `104857600` (100 MB) | Memory limit for TCP reassembly in bytes.                                                                                                                                                                                                      |
| `voip.tcp_batch_size`            | integer  | `32`                 | Number of TCP segments to process per batch.                                                                                                                                                                                                   |
| `voip.tcp_io_threads`            | integer  | `4`                  | Number of I/O threads for TCP processing.                                                                                                                                                                                                      |
| `voip.tcp_buffer_pool_size`      | integer  | `1000`               | Size of the TCP buffer pool.                                                                                                                                                                                                                   |
| `voip.tcp_buffer_max_age`        | duration | `"5m0s"`             | Maximum age of a TCP buffer before forced cleanup.                                                                                                                                                                                             |
| `voip.tcp_buffer_strategy`       | string   | `"adaptive"`         | Buffer allocation strategy: `"fixed"`, `"adaptive"`, or `"ring"`.                                                                                                                                                                              |
| `voip.tcp_compression_level`     | integer  | `1`                  | Compression level for TCP buffer storage (0=none, 1=fast, 9=best).                                                                                                                                                                             |
| `voip.tcp_assembler_max_pages`   | integer  | `100`                | Maximum assembler pages for TCP stream reassembly.                                                                                                                                                                                             |
| `voip.tcp_stream_timeout`        | duration | `"10m0s"`            | Timeout for idle TCP streams.                                                                                                                                                                                                                  |
| `voip.tcp_stream_max_queue_time` | duration | `"2m0s"`             | Maximum time a packet can wait in the stream queue.                                                                                                                                                                                            |
| `voip.tcp_sip_idle_timeout`      | duration | `"2m0s"`             | Idle timeout specifically for SIP TCP streams.                                                                                                                                                                                                 |
| `voip.tcp_opening_timeout`       | duration | `"5m0s"`             | Timeout for TCP connections in opening state.                                                                                                                                                                                                  |
| `voip.tcp_established_timeout`   | duration | `"30m0s"`            | Timeout for established TCP connections.                                                                                                                                                                                                       |
| `voip.tcp_closing_timeout`       | duration | `"5m0s"`             | Timeout for TCP connections in closing state.                                                                                                                                                                                                  |
| `voip.tcp_cleanup_interval`      | duration | `"1m0s"`             | Interval for TCP resource cleanup.                                                                                                                                                                                                             |
| `voip.tcp_latency_optimization`  | boolean  | `false`              | Enable low-latency TCP processing (increases CPU usage).                                                                                                                                                                                       |
| `voip.stream_queue_buffer`       | integer  | `500`                | Buffer size for the TCP stream processing queue.                                                                                                                                                                                               |
| `voip.enable_state_tcp_timeouts` | boolean  | `false`              | Enable state-aware TCP timeouts (different timeouts per connection state).                                                                                                                                                                     |

For `hunt voip`, `--tcp-sip-idle-timeout` overrides `LIPPYCAT_VOIP_TCP_SIP_IDLE_TIMEOUT`, then YAML `voip.tcp_sip_idle_timeout`. Omitted or zero values use the existing `120s` default. Positive text requires an explicit Go duration unit, such as `30s`; native YAML integer zero is also accepted. Nulls, booleans, floats, nonzero unitless numbers, negative spellings, overflow and nonzero values that truncate below one nanosecond are rejected before debug, capture or network startup. A valid higher-priority value can override an invalid lower-priority value. The resolved timeout reaches the SIP TCP stream factory; initial no-byte timers, state-specific timeouts and established-SIP retention keep their existing behavior.

### Flow Control {#flow-control}

| Key                              | Type    | Default | Description                                                         |
| -------------------------------- | ------- | ------- | ------------------------------------------------------------------- |
| `voip.enable_backpressure`       | boolean | `true`  | Enable backpressure when processing falls behind capture rate.      |
| `voip.enable_auto_tuning`        | boolean | `true`  | Automatically adjust internal parameters based on traffic patterns. |
| `voip.enable_call_aware_timeout` | boolean | `false` | Use call-aware timeouts that extend during active calls.            |
| `voip.memory_optimization`       | boolean | `false` | Enable aggressive memory optimization (may reduce throughput).      |

### GPU Acceleration {#gpu-acceleration}

| Key                   | Type    | Default  | Description                                                                             |
| --------------------- | ------- | -------- | --------------------------------------------------------------------------------------- |
| `voip.gpu_enable`     | boolean | `true`   | Enable GPU acceleration for pattern matching. Falls back to CPU if no GPU is available. |
| `voip.gpu_backend`    | string  | `"auto"` | GPU backend: `"auto"`, `"cuda"`, `"opencl"`, `"cpu-simd"`, or `"disabled"`.             |
| `voip.gpu_batch_size` | integer | `1024`   | Number of packets per GPU processing batch.                                             |
| `voip.gpu_max_memory` | integer | `0`      | Maximum GPU memory in bytes (0 = unlimited).                                            |

### Metrics and Monitoring {#metrics-and-monitoring}

| Key                               | Type     | Default | Description                                       |
| --------------------------------- | -------- | ------- | ------------------------------------------------- |
| `voip.metrics_enabled`            | boolean  | `false` | Enable metrics collection.                        |
| `voip.monitoring_enabled`         | boolean  | `false` | Enable runtime monitoring.                        |
| `voip.monitoring_update_interval` | duration | `"30s"` | Interval for monitoring metric updates.           |
| `voip.enable_runtime_metrics`     | boolean  | `true`  | Collect Go runtime metrics.                       |
| `voip.enable_system_metrics`      | boolean  | `false` | Collect system-level metrics (CPU, memory, disk). |
| `voip.tracing_enabled`            | boolean  | `false` | Enable distributed tracing.                       |

---

## Node Configuration {#node-configuration}

### `hunter` — Hunter Node {#hunter--hunter-node}

Hunter nodes capture packets at the network edge and forward them to a processor. See [Edge Capture with `lc hunt`](../part3-distributed/hunt.md) for usage.

#### Core Settings {#core-settings}

| Key                                     | Type     | Default                           | Description                                                                                                |
| --------------------------------------- | -------- | --------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `hunter.id`                             | string   | `""`                              | Hunter identifier. Auto-generated from hostname if empty.                                                  |
| `hunter.hunter_id`                      | string   | `""`                              | Alias for `hunter.id`.                                                                                     |
| `hunter.processor_addr`                 | string   | `""`                              | Address of the processor to connect to (e.g., `"processor:55555"`).                                        |
| `hunter.processors`                     | list     | `[]`                              | Ordered address strings or endpoint objects; alternative to the scalar selector.                           |
| `hunter.failover.attempt_timeout`       | duration | `"10s"`                           | Positive deadline for each processor setup attempt.                                                        |
| `hunter.failover.reconnect_attempts`    | integer  | `1`                               | Active processor retries; `0` advances immediately.                                                        |
| `hunter.failover.retry_initial`         | duration | `"1s"`                            | Positive initial endpoint retry delay before jitter.                                                       |
| `hunter.failover.retry_max`             | duration | `"60s"`                           | Positive maximum retry delay; must not be less than the initial delay.                                     |
| `hunter.interfaces`                     | list     | `["any"]`                         | Network interfaces to capture from.                                                                        |
| `hunter.offline.files` | list | `[]` | Ordered literal file paths; preserves duplicates. Flag `--read-file`, environment `LIPPYCAT_HUNTER_OFFLINE_FILES` (CSV). |
| `hunter.offline.pace` | boolean | `false` | Cancellable timestamp pacing for file input. Flag `--replay-pace`, environment `LIPPYCAT_HUNTER_OFFLINE_PACE`; enabled pacing requires files. |
| `hunter.offline.repeat_count` | integer | `1` | Total complete file-list passes, including the first; `1..4294967295`, files required. Flag `--replay-count`, environment `LIPPYCAT_HUNTER_OFFLINE_REPEAT_COUNT`; flags override environment, YAML and default. |
| `hunter.offline.max_packet_bytes` | integer | `1048576` | Captured packet bytes per record. File input required; see [hunter reader limits](../part3-distributed/hunt.md#ordered-file-input). |
| `hunter.offline.max_record_bytes` | integer | `16777216` | Decoded record bytes, including framing and metadata. File input required; see [hunter reader limits](../part3-distributed/hunt.md#ordered-file-input). |
| `hunter.offline.max_reader_bytes` | integer | `67108864` | Aggregate reader buffering and reserved workspace bytes. File input required; see [hunter reader limits](../part3-distributed/hunt.md#ordered-file-input). |
| `hunter.offline.max_temp_bytes` | integer | `1073741824` | Task-owned temporary storage bytes; streaming does not force spooling. File input required; see [hunter reader limits](../part3-distributed/hunt.md#ordered-file-input). |
| `hunter.offline.max_files` | integer | `1024` | Sequential file arguments; duplicate paths count separately. File input required; see [hunter reader limits](../part3-distributed/hunt.md#ordered-file-input). |
| `hunter.offline.max_interfaces` | integer | `4096` | Aggregate active interface descriptors across open readers. File input required; see [hunter reader limits](../part3-distributed/hunt.md#ordered-file-input). |
| `hunter.capture.snaplen`                | integer  | `262144`                          | Captured bytes per packet; range `1..1048576`, unsupported backend requests fail.                          |
| `hunter.bpf_filter`                     | string   | `""`                              | BPF filter expression for kernel-level packet filtering. See [BPF Filter Reference](bpf-reference.md).     |
| `hunter.buffer_size`                    | integer  | `10000`                           | Internal packet buffer size (number of packets).                                                           |
| `hunter.capture_payload_bytes` | uint64 | `67108864` | Positive retained capture input payload bytes, shared across all sources. Regular share is `floor(3 × total / 4)`; SIP uses the whole pool. Does not bound output, collectors or process RSS. |
| `hunter.forwarding_payload_bytes` | uint64 | `67108864` | Positive hunter-wide queued forwarding payload bytes across capture and connection generations, including encoded queued metadata payloads; independent protocol buffers, parsed metadata objects, serialization scratch and durable storage are excluded. |
| `hunter.sip_buffer_size`                | integer  | `0`                               | SIP priority-lane capacity; `0` automatically matches `hunter.buffer_size`.                                |
| `hunter.batch_size`                     | integer  | `64`                              | Number of packets per gRPC batch to the processor.                                                         |
| `hunter.batch_timeout_ms`               | integer  | `100`                             | Maximum time in ms to wait before sending an incomplete batch.                                             |
| `hunter.batch_queue_size`               | integer  | `1000`                            | Batch send queue capacity; `0` selects 1000 batches.                                                       |
| `hunter.no_filter_policy`               | string   | `"deny"`                          | Behavior when no processor filters are configured: `"allow"` forwards all packets, `"deny"` forwards none. |
| `hunter.forward_mode`                   | string   | `"packets"`                       | Upstream representation: `"packets"` or `"events"`.                                                        |
| `hunter.events.fallback_to_packets`     | boolean  | `false`                           | Permit fallback only in unbound `memory-only` event mode.                                                                                                                                                                                                  |
| `hunter.events.delivery_profile`        | string   | `"reliable"`                      | Event delivery: `"reliable"` or `"memory-only"`.                                                           |
| `hunter.events.destination_id`          | string   | `""`                              | Logical immediate receiver for event custody                                                                                                                                                                                                               |
| `hunter.events.trusted_cert`            | string   | `""`                              | PEM certificate pinning the receiver leaf public key                                                                                                                                                                                                       |
| `hunter.events.spool.dir`               | string   | `"/var/tmp/lippycat-event-spool"` | Recoverable event spool directory.                                                                         |
| `hunter.events.spool.max_bytes`         | integer  | `1073741824`                      | Spool byte limit (0 = unlimited).                                                                          |
| `hunter.events.spool.max_age`           | duration | `"24h"`                           | Spool age limit (0 = unlimited).                                                                           |
| `hunter.events.spool.exhaustion_policy` | string   | `"drop_oldest"`                   | `"drop_oldest"` or `"drop_new"`; losses are reported.                                                      |
| `hunter.debug_listen`                   | string   | `""`                              | Optional pprof debug HTTP listen address. Loopback-only unless `hunter.debug_allow_non_loopback` is true.  |
| `hunter.debug_allow_non_loopback`       | boolean  | `false`                           | Allow the pprof listener to bind non-loopback addresses.                                                   |

Hunter event-spool byte capacity defaults to `1073741824` bytes (1 GiB); `0` means unlimited logical byte capacity. An explicit `--event-spool-max-bytes` value overrides `LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_BYTES`, then the normalized selected YAML file, then the default. The YAML key is `hunter.events.spool.max_bytes`; `events.spool.max_bytes` is a file alias only, with no additional environment alias.

Accepted values range from `0` to `18446744073709551615` (unsigned 64-bit). CLI values, environment values and quoted YAML strings require ASCII decimal digits only; leading zeros in text are decimal. Signs, prefixes, whitespace, suffixes, fractional/exponent notation, empty text and overflow are rejected in these textual values. Native YAML values must decode to a nonnegative integer; floating-point values, booleans, `null` and collections are rejected. Invalid selected values stop startup before debug listeners, stores or capture; a valid higher-priority value can override an invalid lower-priority value. This validation applies only to hunter event-spool byte capacity; retention and storage accounting are unchanged.

Hunter event-spool age defaults to `24h`; explicit `0` means unlimited. An explicit `--event-spool-max-age` value overrides `LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_AGE`, then the normalized selected YAML file, then the default. The YAML key is `hunter.events.spool.max_age`; `events.spool.max_age` remains a file spelling alias, with no additional environment alias.

Use a nonnegative Go duration string such as `30m`, `1.5h`, `1h30m`, `0`, `0s`, or `0.0s`, without surrounding whitespace. YAML also accepts integer `0`; nonzero bare integers, floating-point values, booleans, `null`, and collections are rejected. Negative spellings, including `-0s`, and nonzero strings that Go would truncate to zero, such as `0.5ns` or `+0.5ns`, are rejected so they cannot silently disable the age limit. Empty, malformed, or overflowing durations are also rejected before hunter stores or capture start. A valid higher-priority source can override an invalid lower-priority value. This validation applies only to hunter event-spool age.

<!-- i18n:skip -->

```bash
sudo env LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_AGE=6h \
  lc hunt --processor processor:55555 -i eth0 \
  --tls-ca ca.crt --tls-cert node.crt --tls-key node.key --forward-mode events \
  --event-destination-id central-events --event-trusted-cert central.crt
```

The empty applicable-filter policy uses `hunter.no_filter_policy` or `LIPPYCAT_HUNTER_NO_FILTER_POLICY`; `--no-filter-policy` takes precedence. Only lowercase `allow` and `deny` are valid, and `deny` is the default for every hunter protocol. `allow` remains subject to explicit capture restrictions and does not bypass active application selectors.

#### Hunter Strings and Interfaces {#hunter-strings-and-interfaces}

The common hunter settings below resolve an explicit CLI flag first, then the exact documented environment variable, the selected YAML file, and the default. An explicitly present empty environment value is selected. Scalar YAML settings require strings: numbers, booleans, `null`, collections and NUL bytes are rejected without coercion. Invalid selected string types or mode/profile names stop startup before debug listeners, stores or capture; a valid higher-priority value can override an invalid lower-priority leaf. These rules apply to the listed common hunter settings.

| CLI flag                          | YAML key                                | Environment variable                             | Default                         |
| --------------------------------- | --------------------------------------- | ------------------------------------------------ | ------------------------------- |
| `--id` (`-I`)                     | `hunter.id`                             | `LIPPYCAT_HUNTER_ID`                             | `""`                            |
| `--interface` (`-i`)              | `hunter.interfaces`                     | `LIPPYCAT_HUNTER_INTERFACES`                     | `["any"]`                       |
| `--filter` (`-f`)                 | `hunter.bpf_filter`                     | `LIPPYCAT_HUNTER_BPF_FILTER`                     | `""`                            |
| `--tls-cert`                      | `hunter.tls.cert_file`                  | `LIPPYCAT_HUNTER_TLS_CERT_FILE`                  | `""`                            |
| `--tls-key`                       | `hunter.tls.key_file`                   | `LIPPYCAT_HUNTER_TLS_KEY_FILE`                   | `""`                            |
| `--tls-ca`                        | `hunter.tls.ca_file`                    | `LIPPYCAT_HUNTER_TLS_CA_FILE`                    | `""`                            |
| `--forward-mode`                  | `hunter.forward_mode`                   | `LIPPYCAT_HUNTER_FORWARD_MODE`                   | `packets`                       |
| `--event-delivery-profile`        | `hunter.events.delivery_profile`        | `LIPPYCAT_HUNTER_EVENTS_DELIVERY_PROFILE`        | `reliable`                      |
| `--event-spool-dir`               | `hunter.events.spool.dir`               | `LIPPYCAT_HUNTER_EVENTS_SPOOL_DIR`               | `/var/tmp/lippycat-event-spool` |
| `--event-spool-exhaustion-policy` | `hunter.events.spool.exhaustion_policy` | `LIPPYCAT_HUNTER_EVENTS_SPOOL_EXHAUSTION_POLICY` | `drop_oldest`                   |
| `--debug-listen`                  | `hunter.debug_listen`                   | `LIPPYCAT_HUNTER_DEBUG_LISTEN`                   | `""`                            |
| `--packet-delivery-profile`       | `hunter.packets.delivery_profile`       | `LIPPYCAT_HUNTER_PACKETS_DELIVERY_PROFILE`       | `best-effort`                   |
| `--packet-ack-scope`              | `hunter.packets.ack_scope`              | `LIPPYCAT_HUNTER_PACKETS_ACK_SCOPE`              | `""`                            |
| `--destination-access`            | `hunter.destination_access`             | `LIPPYCAT_HUNTER_DESTINATION_ACCESS`             | `enabled`                       |

Empty ID, BPF, TLS-path and debug-listen values clear lower-priority values; an empty ID then uses the hostname. Reliable event forwarding requires a nonempty event-spool directory.

Empty forwarding mode, event delivery profile, spool exhaustion policy and raw delivery profile select `packets`, `reliable`, `drop_oldest` and `best-effort` respectively. These names are case-insensitive; only event/raw delivery profiles also normalize hyphens to underscores. Values are not trimmed. Receipt scope accepts only empty, `receiver` or `central`, case-sensitively; empty becomes `receiver` in reliable raw mode.

The canonical ID is `hunter.id` with `--id` (`-I`) or `LIPPYCAT_HUNTER_ID`. The legacy file key `hunter.hunter_id` remains an alias; duplicate file definitions must agree in value and type, and conflicts fail file loading. Values still undergo string validation. There is no legacy environment alias. Deprecated `--hunter-id` remains a CLI alias when used alone; combining it with `--id` is rejected before debug startup, even if their values agree.

`--interface` accepts repeated flags and comma-separated values. `LIPPYCAT_HUNTER_INTERFACES` accepts one RFC 4180 CSV record; YAML accepts only a native list of strings, not a scalar or a mixed/null list. Existing comma-joined entries are split once across all sources. Names preserve exact spaces and order; there is no trimming, deduplication or inferred source. Each name must be nonempty, valid UTF-8, NUL-free and at most `4096` bytes. An explicit empty list is invalid. A supplied list replaces lower-priority lists and the omitted `["any"]` default; interface existence and capture-access failures remain activation errors.

The root `events`/`packets` and `hunter.events`/`hunter.packets` mappings remain file aliases only; they add no environment-variable names.

#### Hunter Boolean Settings {#hunter-boolean-settings}

The nine common hunter switches below resolve an explicitly changed CLI flag first, then the exact documented environment variable, the selected YAML file, and the default. A bare boolean flag means `true`; an explicit value such as `--inventory=false` overrides lower-priority sources. Native YAML booleans and full `true`/`false` strings are accepted case-insensitively, including `TrUe`. Whitespace, numeric values, abbreviated forms, `on`/`off`, `null`, collections and empty strings are rejected when selected; an explicitly empty environment value is invalid. A valid higher-priority value can override an invalid lower-priority leaf. These rules apply to the listed hunter switches.

| CLI flag                      | YAML key                            | Environment variable                         | Default |
| ----------------------------- | ----------------------------------- | -------------------------------------------- | ------- |
| `--promisc` (`-p`)            | `promiscuous`                       | `LIPPYCAT_PROMISCUOUS`                       | `false` |
| `--esp-null`                  | `esp_null`                          | `LIPPYCAT_ESP_NULL`                          | `false` |
| `--esp-heuristic`             | `esp_heuristic`                     | `LIPPYCAT_ESP_HEURISTIC`                     | `false` |
| `--disk-buffer`               | `hunter.disk_buffer.enabled`        | `LIPPYCAT_HUNTER_DISK_BUFFER_ENABLED`        | `false` |
| `--event-fallback-to-packets` | `hunter.events.fallback_to_packets` | `LIPPYCAT_HUNTER_EVENTS_FALLBACK_TO_PACKETS` | `false` |
| `--debug-allow-non-loopback`  | `hunter.debug_allow_non_loopback`   | `LIPPYCAT_HUNTER_DEBUG_ALLOW_NON_LOOPBACK`   | `false` |
| `--dns-notices`               | `events.dns.notices`                | `LIPPYCAT_EVENTS_DNS_NOTICES`                | `false` |
| `--inventory`                 | `events.inventory.enabled`          | `LIPPYCAT_EVENTS_INVENTORY_ENABLED`          | `true`  |
| `--ssh-analysis`              | `events.ssh.enabled`                | `LIPPYCAT_EVENTS_SSH_ENABLED`                | `true`  |

The hunter reads `LIPPYCAT_PROMISCUOUS` and `LIPPYCAT_PCAP_BUFFER_SIZE` when resolving live capture settings. It ignores the unprefixed `PROMISCUOUS` and `PCAP_BUFFER_SIZE` variables, including when checking a file replay command for conflicting live options. Each live interface receives the buffer size selected at startup.

DNS notices retain a legacy fallback when the canonical CLI/environment/YAML setting is omitted: `dns.detect_tunneling` or `LIPPYCAT_DNS_DETECT_TUNNELING` still applies, or a nonempty `processor.tunneling_command` enables detection if the legacy setting is also absent. The selected legacy value uses the same strict boolean rules on every hunter profile. Explicit canonical `false` overrides the fallback, including a malformed legacy value. Dedicated DNS retains its existing enabled default; other profiles remain disabled when neither path enables detection. When the command supplies the fallback, its YAML value must be a string. An empty string uses the profile default.

The root `events` and `hunter.events` mappings remain YAML file aliases; they do not create additional environment names. Use the exact environment variable listed for each setting.

All hunter commands resolve ESP ICV size from an explicit `--esp-icv-size`, then `LIPPYCAT_ESP_ICV_SIZE`, then YAML `esp_icv_size`, then `-1` (automatic). Supported byte counts are `-1`, `0`, `8`, `12` and `16`; zero explicitly selects no ICV bytes. CLI, environment and quoted YAML values use signed decimal integers without whitespace, prefixes or fractional notation; native YAML values must be integers. Empty, null, wrongly typed, overflowing and unsupported values fail before debug listeners, capture or stores, even when ESP normalization is disabled. A valid higher-priority value may override an invalid lower-priority value. The unprefixed `ESP_ICV_SIZE` environment variable is not an alias. Other capture commands retain their existing ESP parsing.

Hunter startup diagnostics report the configured ESP mode (`disabled`, `explicit-null` or `content-heuristic`), the configured ICV byte count and automatic or fixed ICV policy. They describe the owned configuration, not observed decoding success, encryption or integrity authentication. Embedded hunters without an owned ESP candidate report unavailable settings instead of reading global configuration again.

#### Hunter Resource Settings {#hunter-resource-settings}

Hunter resource settings below resolve explicit CLI flags, their documented environment variables, YAML, then defaults. CLI values, environment values, and quoted YAML strings require decimal digits without whitespace, signs, fractions, exponent notation, or units. Native YAML values must be integers; booleans, floats, lists, and mappings are rejected. The signed `pcap_buffer_size` exception permits a leading sign. Overflow is rejected before allocation, duration conversion, capture, or persistent-store initialization.

| CLI flag               | YAML key                    | Environment variable                 | Default and unit      |
| ---------------------- | --------------------------- | ------------------------------------ | --------------------- |
| `--snaplen`            | `hunter.capture.snaplen`    | `LIPPYCAT_HUNTER_CAPTURE_SNAPLEN`    | 262144 bytes          |
| `--buffer-size`        | `hunter.buffer_size`        | `LIPPYCAT_HUNTER_BUFFER_SIZE`        | 10000 packets         |
| `--sip-buffer-size`    | `hunter.sip_buffer_size`    | `LIPPYCAT_HUNTER_SIP_BUFFER_SIZE`    | 0 (automatic) packets |
| `--batch-size`         | `hunter.batch_size`         | `LIPPYCAT_HUNTER_BATCH_SIZE`         | 64 packets            |
| `--batch-timeout`      | `hunter.batch_timeout_ms`   | `LIPPYCAT_HUNTER_BATCH_TIMEOUT_MS`   | 100 milliseconds      |
| `--batch-queue-size`   | `hunter.batch_queue_size`   | `LIPPYCAT_HUNTER_BATCH_QUEUE_SIZE`   | 1000 batches          |
| `--slow-interval-ms`   | `hunter.slow_interval_ms`   | `LIPPYCAT_HUNTER_SLOW_INTERVAL_MS`   | 100 milliseconds      |
| `--pcap-buffer-size`   | `pcap_buffer_size`          | `LIPPYCAT_PCAP_BUFFER_SIZE`          | 16777216 bytes        |
| `--disk-buffer-max-mb` | `hunter.disk_buffer.max_mb` | `LIPPYCAT_HUNTER_DISK_BUFFER_MAX_MB` | 1024 binary MiB       |

Packet-buffer and batch sizes, batch timeout, and SLOW interval must be positive. SIP capacity and batch queue accept `0` to select the regular capacity and 1000 batches respectively. Disk-buffer capacity uses binary MiB; `0` selects 1024 MiB. Nonpositive kernel-buffer values select 16777216 bytes; positive values must fit libpcap's signed 32-bit byte range. Aggregate buffer sizes and MiB-to-byte conversions are checked for overflow.

#### Hunter Shutdown {#hunter-shutdown}

`--shutdown-drain-timeout-ms` maps to YAML `hunter.shutdown_drain_timeout_ms` and environment `LIPPYCAT_HUNTER_SHUTDOWN_DRAIN_TIMEOUT_MS`; the default is `5000` milliseconds.

`--shutdown-timeout-ms` maps to YAML `hunter.shutdown_timeout_ms` and environment `LIPPYCAT_HUNTER_SHUTDOWN_TIMEOUT_MS`; the default is `10000` milliseconds.

Explicit flags override the exact environment variable, YAML, then the default. Values require positive decimal integer milliseconds within the platform integer and duration range; drain must not exceed total. Zero, signs, whitespace, fractional values, units, nulls and wrong YAML types are rejected. A valid higher-priority value can override an invalid lower-priority value. Both deadlines start at the first stop request, even during resourceful construction or protocol setup, including cleanup in the total budget; repeated requests cannot extend them. See [Graceful Shutdown](../part3-distributed/hunt.md#graceful-shutdown) for accepted work, retained custody and cleanup ownership.

#### Hunter TLS {#hunter-tls}

The effective hunter report shows which source set `LIPPYCAT_PRODUCTION`, `hunter.insecure` and `hunter.tls.skip_verify`. Use `LIPPYCAT_HUNTER_INSECURE` and `LIPPYCAT_HUNTER_TLS_SKIP_VERIFY` for environment overrides. With plaintext transport, certificate verification has a null effective value. Conflicting transport settings cause an error before capture.

| Key                      | Type    | Default | Description                                                             |
| ------------------------ | ------- | ------- | ----------------------------------------------------------------------- |
| `hunter.api_key`         | string  | `""`    | Optional API key for processor authentication; requires TLS.            |
| `hunter.tls.cert_file`   | string  | `""`    | Path to client TLS certificate (for mTLS).                              |
| `hunter.tls.key_file`    | string  | `""`    | Path to client TLS private key.                                         |
| `hunter.tls.ca_file`     | string  | `""`    | Path to CA certificate for verifying the processor.                     |
| `hunter.tls.skip_verify` | boolean | `false` | Skip TLS certificate verification (insecure, testing only).             |
| `hunter.tls.ports`       | string  | `"443"` | TLS ports for protocol detection.                                       |
| `hunter.insecure`        | boolean | `false` | Disable TLS for local testing. Blocked when `LIPPYCAT_PRODUCTION=true`. |

Hunter credentials use `--api-key`, `LIPPYCAT_HUNTER_API_KEY`, or `hunter.api_key`, in that precedence order. See [API Key Authentication](../part5-advanced/security.md#api-key-authentication) for validation and transport requirements.

#### Hunter Protocol Filters {#hunter-protocol-filters}

Hunters support protocol-specific subcommands (`lc hunt dns`, `lc hunt voip`,
etc.) with dedicated filter settings. `lc hunt radius` instead uses the
[shared RADIUS settings](../part5-advanced/radius.md#shared-flags-and-configuration),
so the same criteria and correlation policy can be reused by sniff, hunt, and
tap:

**`hunter.dns` — DNS filtering:**

| Key                   | Type    | Default | Description           |
| --------------------- | ------- | ------- | --------------------- |
| `hunter.dns.ports`    | string  | `"53"`  | DNS ports.            |
| `hunter.dns.udp_only` | boolean | `false` | UDP-only DNS capture. |

**`hunter.http` — HTTP filtering:**

| Key                           | Type    | Default                    | Description             |
| ----------------------------- | ------- | -------------------------- | ----------------------- |
| `hunter.http.ports`           | string  | `"80,8080,8000,3000,8888"` | HTTP ports.             |
| `hunter.http.capture_body`    | boolean | `false`                    | Capture HTTP body.      |
| `hunter.http.max_body_size`   | integer | `65536`                    | Max body size in bytes. |
| `hunter.http.host`            | string  | `""`                       | Host filter pattern.    |
| `hunter.http.path`            | string  | `""`                       | Path filter pattern.    |
| `hunter.http.method`          | string  | `""`                       | HTTP method filter.     |
| `hunter.http.status`          | string  | `""`                       | Status code filter.     |
| `hunter.http.keywords`        | string  | `""`                       | Content keywords.       |
| `hunter.http.tls_keylog`      | string  | `""`                       | Nonempty value rejected. |
| `hunter.http.tls_keylog_pipe` | string  | `""`                       | Nonempty value rejected. |

**`hunter.email` — Email filtering:**

| Key                          | Type    | Default     | Description                                                             |
| ---------------------------- | ------- | ----------- | ----------------------------------------------------------------------- |
| `hunter.email.smtp_ports`    | string  | `"25,587"`  | Plaintext SMTP ports; requires `"smtp"` or `"all"`.                     |
| `hunter.email.imap_ports`    | string  | `"143"`     | Plaintext IMAP ports; requires `"imap"` or `"all"`.                     |
| `hunter.email.pop3_ports`    | string  | `"110"`     | Plaintext POP3 ports; requires `"pop3"` or `"all"`.                     |
| `hunter.email.protocol`      | string  | `"smtp"`    | Plaintext `"smtp"`, `"pop3"`, `"imap"` or `"all"` packet mode.          |
| `hunter.email.capture_body`  | boolean | `false`     | Capture email body.                                                     |
| `hunter.email.max_body_size` | integer | `65536`     | Max body size.                                                          |
| `hunter.email.sender`        | string  | `""`        | Sender filter.                                                          |
| `hunter.email.recipient`     | string  | `""`        | Recipient filter.                                                       |
| `hunter.email.subject`       | string  | `""`        | Subject filter.                                                         |
| `hunter.email.mailbox`       | string  | `""`        | Local IMAP mailbox glob patterns; requires `"imap"` or `"all"`.         |
| `hunter.email.command`       | string  | `""`        | Local IMAP message-command glob patterns; requires `"imap"` or `"all"`. |
| `hunter.email.keywords`      | string  | `""`        | Content keywords.                                                       |

Hunter email settings resolve CLI, exact `LIPPYCAT_HUNTER_EMAIL_*` environment variables, YAML, then defaults. Port settings use `LIPPYCAT_HUNTER_EMAIL_SMTP_PORTS`, `LIPPYCAT_HUNTER_EMAIL_POP3_PORTS` and `LIPPYCAT_HUNTER_EMAIL_IMAP_PORTS`; the protocol setting uses `LIPPYCAT_HUNTER_EMAIL_PROTOCOL`. Explicit empty/invalid ports, duplicate or overlapping server ports, and implicit TLS ports `465`, `993`, `995` fail startup. Port options for inactive protocols are rejected. Mailbox/command settings require `imap` or `all`; POP3, IMAP and combined event modes are unsupported. Body capture remains opt-in; `max_body_size` must be a positive decimal integer representable by the email metadata format. These hunter restrictions do not change `sniff email` or `tap email` mode selection.

**`hunter.voip` — VoIP filtering:**

| Key                           | Type    | Default | Description            |
| ----------------------------- | ------- | ------- | ---------------------- |
| `hunter.voip.sip_ports`       | string  | `""`    | SIP ports.             |
| `hunter.voip.rtp_port_ranges` | string  | `""`    | RTP port ranges.       |
| `hunter.voip.udp_only`        | boolean | `false` | UDP-only VoIP capture. |

Set hunter SIP ports with `--sip-port`, then `LIPPYCAT_HUNTER_VOIP_SIP_PORTS`, then the selected YAML `hunter.voip.sip_ports`. Use a comma-separated list of ports from 1 through 65535. Whitespace around a port is allowed. Empty list members cause a startup error. An exact empty string clears the port restriction. The same list rules apply to RTP ranges from `--rtp-port-range`, `LIPPYCAT_HUNTER_VOIP_RTP_PORT_RANGES` or `hunter.voip.rtp_port_ranges`. Write each range as `start-end`.

**`hunter.voip_filter` — GPU-accelerated VoIP filtering:**

| Key                                 | Type    | Default  | Description                                        |
| ----------------------------------- | ------- | -------- | -------------------------------------------------- |
| `hunter.voip_filter.enabled`        | boolean | `false`  | Enable GPU-accelerated VoIP filtering at the edge. |
| `hunter.voip_filter.gpu_backend`    | string  | `"auto"` | GPU backend for edge filtering.                    |
| `hunter.voip_filter.gpu_batch_size` | integer | `100`    | Batch size for GPU filter processing.              |

#### Disk Buffer {#disk-buffer}

In best-effort packet mode, the legacy disk overflow buffer is available to every hunter protocol. Reliable raw delivery rejects this buffer and uses its own retained store; the event spool remains separate.

For the disk directory, an explicit `--disk-buffer-dir` overrides `LIPPYCAT_HUNTER_DISK_BUFFER_DIR`, then selected YAML `hunter.disk_buffer.dir`, then `/var/tmp/lippycat-buffer`. The selected value must be a nonempty string without a NUL byte. Spaces in paths are preserved; values are not trimmed. A selected wrong type, empty string or NUL byte is rejected before debug listeners, stores or capture start. A valid higher-priority value can override an invalid lower-priority value.

When the connection to the processor is interrupted, the hunter can buffer packets to disk:

| Key                          | Type    | Default                      | Description                                                   |
| ---------------------------- | ------- | ---------------------------- | ------------------------------------------------------------- |
| `hunter.disk_buffer.enabled` | boolean | `false`                      | Enable disk buffering for network interruptions.              |
| `hunter.disk_buffer.dir`     | string  | `"/var/tmp/lippycat-buffer"` | Directory for disk buffer files.                              |
| `hunter.disk_buffer.max_mb`  | integer | `1024`                       | Legacy disk buffer limit in binary MiB; `0` selects 1024 MiB. |

### `processor` — Processor Node {#processor--processor-node}

Processor nodes receive packets from hunters, perform analysis, write PCAPs, and serve TUI clients. See [Central Aggregation with `lc process`](../part3-distributed/process.md) for usage.

#### Core Settings {#core-settings-1}

| Key                                        | Type     | Default                                     | Description                                                                                                  |
| ------------------------------------------ | -------- | ------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `processor.id`                             | string   | `""`                                        | Processor identifier. Auto-generated from hostname if empty.                                                 |
| `processor.processor_id`                   | string   | `""`                                        | Alias for `processor.id`.                                                                                    |
| `processor.listen_addr`                    | string   | `":55555"`                                  | Address to listen on for hunter and TUI connections.                                                         |
| `processor.processor_addr`                 | string   | `""`                                        | Address of an upstream processor for hierarchical forwarding.                                                |
| `processor.processors`                     | list     | `[]`                                        | Ordered address strings or endpoint objects; alternative to the scalar selector.                             |
| `processor.failover.attempt_timeout`       | duration | `"10s"`                                     | Positive deadline for each processor setup attempt.                                                          |
| `processor.failover.reconnect_attempts`    | integer  | `1`                                         | Active processor retries; `0` advances immediately.                                                          |
| `processor.failover.retry_initial`         | duration | `"1s"`                                      | Positive initial endpoint retry delay before jitter.                                                         |
| `processor.failover.retry_max`             | duration | `"60s"`                                     | Positive maximum retry delay; must not be less than the initial delay.                                       |
| `processor.upstream_addr`                  | string   | `""`                                        | Alias for `processor.processor_addr`.                                                                        |
| `processor.forward_mode`                   | string   | `"packets"`                                 | Upstream representation: `"packets"` or normalized `"events"`.                                               |
| `processor.events.fallback_to_packets`     | boolean  | `false`                                     | Permit fallback only in unbound `memory-only` event mode.                                                    |
| `processor.events.delivery_profile`        | string   | `"reliable"`                                | Upstream event delivery: `"reliable"` or `"memory-only"`.                                                    |
| `processor.events.destination_id`          | string   | `""`                                        | Logical immediate receiver for event custody                                                                 |
| `processor.events.trusted_cert`            | string   | `""`                                        | PEM certificate pinning the receiver leaf public key                                                         |
| `processor.events.spool.dir`               | string   | `"/var/tmp/lippycat-processor-event-spool"` | Recoverable per-producer upstream event spool root.                                                          |
| `processor.events.spool.max_bytes`         | integer  | `1073741824`                                | Logical event spool byte limit (0 = unlimited).                                                              |
| `processor.events.spool.max_age`           | duration | `"24h"`                                     | Maximum retained event-batch age (0 = unlimited).                                                            |
| `processor.events.spool.exhaustion_policy` | string   | `"drop_oldest"`                             | Event spool exhaustion policy: `"drop_oldest"` or `"drop_new"`.                                              |
| `processor.max_hunters`                    | integer  | `100`                                       | Maximum concurrent hunter connections (0 = unlimited).                                                       |
| `processor.max_subscribers`                | integer  | `100`                                       | Maximum TUI subscriber connections (0 = unlimited).                                                          |
| `processor.events.allow_sensitive_fields`  | boolean  | `false`                                     | Permit authorized event subscribers to request sensitive HTTP, SMTP, and file fields.                        |
| `processor.events.allow_file_metadata`     | boolean  | `false`                                     | Permit authorized event subscribers to request file metadata; file content is never exposed.                 |
| `processor.display_stats`                  | boolean  | `true`                                      | Display periodic statistics to stdout.                                                                       |
| `processor.enable_detection`               | boolean  | `true`                                      | Enable protocol detection on received packets.                                                               |
| `processor.events.ingress.profile`         | string   | `"memory-only"`                             | Event acknowledgement profile: `"memory-only"` or `"reliable"`.                                              |
| `processor.events.ingress.destination_id`  | string   | `""`                                        | Logical event custody identity served locally                                                                |
| `processor.events.ingress.wal_dir`         | string   | `""`                                        | Recoverable event-ingress WAL directory; required for reliable ingress.                                      |
| `processor.events.ingress.wal_max_bytes`   | integer  | `1073741824`                                | Maximum event-ingress WAL size.                                                                              |
| `processor.events.ingress.max_batch_bytes` | integer  | `4194304`                                   | Maximum accepted serialized event batch; minimum 4194304 for durable sender compatibility.                   |
| `processor.filter_file`                    | string   | `""`                                        | Explicit managed filter snapshot path; see [managed storage](#managed-storage).                              |
| `processor.write_file`                     | string   | `""`                                        | Path for unified PCAP output (all traffic to one file).                                                      |
| `processor.command_concurrency`            | integer  | `10`                                        | Maximum concurrent command hook executions.                                                                  |
| `processor.command_timeout`                | duration | `"30s"`                                     | Timeout for command hook execution.                                                                          |
| `processor.debug_listen`                   | string   | `""`                                        | Optional pprof debug HTTP listen address. Loopback-only unless `processor.debug_allow_non_loopback` is true. |
| `processor.debug_allow_non_loopback`       | boolean  | `false`                                     | Allow the pprof listener to bind non-loopback addresses.                                                     |

#### Processor TLS {#processor-tls}

| Key                         | Type    | Default | Description                                                             |
| --------------------------- | ------- | ------- | ----------------------------------------------------------------------- |
| `processor.tls.cert_file`   | string  | `""`    | Path to server TLS certificate.                                         |
| `processor.tls.key_file`    | string  | `""`    | Path to server TLS private key.                                         |
| `processor.tls.ca_file`     | string  | `""`    | Path to CA certificate for client verification (mTLS).                  |
| `processor.tls.client_auth` | boolean | `false` | Require client certificates (mutual TLS).                               |
| `processor.insecure`        | boolean | `false` | Disable TLS for local testing. Blocked when `LIPPYCAT_PRODUCTION=true`. |

TLS is enabled by default unless `processor.insecure` is true. Provide `processor.tls.cert_file` and `processor.tls.key_file` for encrypted serving.

#### Per-Call PCAP (VoIP) {#per-call-pcap-voip}

| Key                                       | Type     | Default                       | Description                                                                                           |
| ----------------------------------------- | -------- | ----------------------------- | ----------------------------------------------------------------------------------------------------- |
| `processor.per_call_pcap.enabled`         | boolean  | `false`                       | Write separate PCAP files per VoIP call.                                                              |
| `processor.per_call_pcap.output_dir`      | string   | `"./pcaps"`                   | Directory for per-call PCAP files.                                                                    |
| `processor.per_call_pcap.file_pattern`    | string   | `"{timestamp}_{callid}.pcap"` | Filename pattern. Placeholders: `{timestamp}`, `{callid}`.                                            |
| `processor.per_call_pcap.max_idle`        | duration | `"10m"`                       | Close idle per-call PCAP writers after this duration (0 disables idle close).                         |
| `processor.per_call_pcap.max_writers`     | integer  | `0`                           | Soft active-writer pressure threshold (0 = disabled). Active calls are preserved above the threshold. |
| `processor.per_call_pcap.closed_call_ttl` | duration | `"1h"`                        | Suppress duplicate close handling for completed calls for this duration.                              |

#### Auto-Rotating PCAP {#auto-rotating-pcap}

| Key                                       | Type     | Default                 | Description                                                 |
| ----------------------------------------- | -------- | ----------------------- | ----------------------------------------------------------- |
| `processor.auto_rotate_pcap.enabled`      | boolean  | `false`                 | Enable automatic PCAP file rotation.                        |
| `processor.auto_rotate_pcap.output_dir`   | string   | `"./auto-rotate-pcaps"` | Directory for rotated PCAP files.                           |
| `processor.auto_rotate_pcap.file_pattern` | string   | `"{timestamp}.pcap"`    | Filename pattern. Placeholder: `{timestamp}`.               |
| `processor.auto_rotate_pcap.max_size`     | string   | `"100M"`                | Maximum file size before rotation (e.g., `"100M"`, `"1G"`). |
| `processor.auto_rotate_pcap.idle_timeout` | duration | `"30s"`                 | Time with no packets before rotating the current file.      |

#### Command Hooks {#command-hooks}

| Key                             | Type     | Default | Description                                                                                                  |
| ------------------------------- | -------- | ------- | ------------------------------------------------------------------------------------------------------------ |
| `processor.pcap_command`        | string   | `""`    | Command to run when a per-call PCAP file is completed. Placeholder: `%pcap%` is replaced with the file path. |
| `processor.voip_command`        | string   | `""`    | Command to run when a VoIP call ends. Placeholders: `%callid%`, `%dirname%`.                                 |
| `processor.tunneling_command`   | string   | `""`    | Command to run when DNS tunneling is detected.                                                               |
| `processor.tunneling_threshold` | float    | `0.7`   | DNS tunneling score threshold for `processor.tunneling_command`.                                             |
| `processor.tunneling_debounce`  | duration | `"5m"`  | Minimum time between DNS tunneling command executions per domain.                                            |

#### Virtual Interface {#virtual-interface}

| Key                             | Type    | Default | Description                                                        |
| ------------------------------- | ------- | ------- | ------------------------------------------------------------------ |
| `processor.virtual_interface`   | boolean | `false` | Create a virtual network interface for replaying received packets. |
| `processor.vif_type`            | string  | `"tap"` | Virtual interface type: `"tap"` or `"tun"`.                        |
| `processor.vif_name`            | string  | `"lc0"` | Name of the virtual interface.                                     |
| `processor.vif_buffer_size`     | integer | `65536` | Buffer size for the virtual interface.                             |
| `processor.vif_drop_privileges` | string  | `""`    | User to drop privileges to after creating the virtual interface.   |
| `processor.vif_netns`           | string  | `""`    | Network namespace for the virtual interface.                       |

#### TLS Key Log {#tls-key-log}

| Key                               | Type   | Default | Description                                            |
| --------------------------------- | ------ | ------- | ------------------------------------------------------ |
| `processor.tls_keylog.output_dir` | string | `""`    | Directory for TLS key log files received from hunters. |

#### Lawful Interception (LI) {#lawful-interception-li}

These settings require the `li` build tag. See [Lawful Interception](../part5-advanced/lawful-interception.md) for details.
When `processor.li.enabled` is `true`, the X1 listen address, certificate, key,
and client CA must all be configured. The processor or tap exits during startup
if any of them is missing.

| Key                                     | Type     | Default   | Description                                                                   |
| --------------------------------------- | -------- | --------- | ----------------------------------------------------------------------------- |
| `processor.li.enabled`                  | boolean  | `false`   | Enable lawful interception support.                                           |
| `processor.li.x1_listen_addr`           | string   | `":8443"` | Listen address for the X1 (ADMF) interface.                                   |
| `processor.li.x1_tls_cert`              | string   | `""`      | TLS certificate for the X1 server.                                            |
| `processor.li.x1_tls_key`               | string   | `""`      | TLS private key for the X1 server.                                            |
| `processor.li.x1_tls_ca`                | string   | `""`      | **Required when LI is enabled.** CA certificate for ADMF client verification. |
| `processor.li.admf_endpoint`            | string   | `""`      | ADMF endpoint for X1 registration.                                            |
| `processor.li.admf_keepalive`           | duration | `"30s"`   | ADMF keepalive interval.                                                      |
| `processor.li.admf_tls_cert`            | string   | `""`      | TLS certificate for ADMF connection.                                          |
| `processor.li.admf_tls_key`             | string   | `""`      | TLS private key for ADMF connection.                                          |
| `processor.li.admf_tls_ca`              | string   | `""`      | CA certificate for ADMF verification.                                         |
| `processor.li.admf_sync_on_startup`     | boolean  | `true`    | Query ADMF for task/destination state on startup.                             |
| `processor.li.admf_sync_timeout`        | duration | `"30s"`   | Timeout for the startup state sync request.                                   |
| `processor.li.admf_reconcile_interval`  | duration | `"5m"`    | Periodic ADMF reconciliation interval (0 = disabled).                         |
| `processor.li.delivery_tls_cert`        | string   | `""`      | TLS certificate for X2/X3 delivery connections.                               |
| `processor.li.delivery_tls_key`         | string   | `""`      | TLS private key for X2/X3 delivery.                                           |
| `processor.li.delivery_tls_ca`          | string   | `""`      | CA certificate for MDF verification.                                          |
| `processor.li.delivery_tls_pinned_cert` | list     | `[]`      | Pinned certificates for MDF connections.                                      |

Optional SIP call-leg grouping uses `processor.li.correlation` or `tap.li.correlation`, with every matching rule disabled by default. The [call-leg correlation reference](../part5-advanced/sip-call-leg-correlation.md#correlation-configuration) lists all keys, matching precedence, bounds, restart limitations and dedicated encrypted-store setup. Configuration is independent of task authorization and source packet selection. Response-only legs require initial-request evidence; optional `response_wait` delays the first reservation to allow a reordered initial INVITE to arrive; storage backlog leaves new adoptions standalone. Configured-store startup errors never trigger automatic store-free fallback.

The correlation `wait_timeout` (default `5s`) and `shutdown_timeout` (default `10s`)
are positive durations under either prefix. They bound a fixed reservation wait
and one shared correlation shutdown budget, independently of delivery socket
timeouts and queue flushing.

`response_wait` defaults to `false`; `response_wait_window` defaults to `5ms`.
The undecided response queue is bounded by `max_pending_dialogs` (`1000`),
`max_pending_packets` (`10000`) and `max_pending_bytes` (`16777216`). These are
separate from persistence waiting and its deferred snapshots. Timeout or pressure
selects standalone; cancellation and shutdown can discard waiting products.
The queue is volatile and does not survive restart. `identity_profiles` defaults
to `[]`; profiles affect R1/R2 comparison keys only and do not enable matching or
authorize packets. See the reference for profile fields and collision limitations.

### `tap` — Tap Node {#tap--tap-node}

Tap combines local capture with processor capabilities. See [Standalone Mode with `lc tap`](../part3-distributed/tap.md) for usage. Tap shares many settings with both `hunter` and `processor`.

#### Core Settings {#core-settings-2}

Tap packet and batch settings accept strict decimal integers: `tap.buffer_size`, `tap.batch_size` and `tap.batch_timeout_ms` must be positive; `tap.sip_buffer_size: 0` retains automatic matching to the regular capacity. Their exact environment variables are `LIPPYCAT_TAP_BUFFER_SIZE`, `LIPPYCAT_TAP_BATCH_SIZE`, `LIPPYCAT_TAP_BATCH_TIMEOUT_MS` and `LIPPYCAT_TAP_SIP_BUFFER_SIZE`. Changed CLI flags override environment, then YAML and defaults. Malformed types, negative counts, duration overflow and unrepresentable allocations fail before capture, debug listeners or processor storage. The shared `pcap_buffer_size` key and `LIPPYCAT_PCAP_BUFFER_SIZE` keep the nonpositive default sentinel and the positive signed 32-bit backend bound. Typed source embeddings retain zero defaults; checked construction returns invalid resource errors before allocation.

| Key                            | Type     | Default   | Description                                                                                               |
| ------------------------------ | -------- | --------- | --------------------------------------------------------------------------------------------------------- |
| `tap.id`                       | string   | `""`      | Tap node identifier.                                                                                      |
| `tap.tap_id`                   | string   | `""`      | Alias for `tap.id`.                                                                                       |
| `tap.interfaces`               | list     | `["any"]` | Network interfaces to capture from.                                                                       |
| `tap.offline.files` | list | `[]` | Ordered literal file paths; preserves duplicates. Flag `--read-file`, environment `LIPPYCAT_TAP_OFFLINE_FILES` (CSV). |
| `tap.offline.pace` | boolean | `false` | Cancellable timestamp pacing for file input. Flag `--replay-pace`, environment `LIPPYCAT_TAP_OFFLINE_PACE`; enabled pacing requires files. |
| `tap.offline.repeat_count` | integer | `1` | Total complete file-list passes, including the first; `1..4294967295`, files required. Flag `--replay-count`, environment `LIPPYCAT_TAP_OFFLINE_REPEAT_COUNT`; flags override environment, YAML and default. |
| `tap.offline.max_packet_bytes` | integer | `1048576` | Captured packet bytes per record. File input required; see [tap reader limits](../part3-distributed/tap.md#ordered-file-input). |
| `tap.offline.max_record_bytes` | integer | `16777216` | Decoded record bytes, including framing and metadata. File input required; see [tap reader limits](../part3-distributed/tap.md#ordered-file-input). |
| `tap.offline.max_reader_bytes` | integer | `67108864` | Aggregate reader buffering and reserved workspace bytes. File input required; see [tap reader limits](../part3-distributed/tap.md#ordered-file-input). |
| `tap.offline.max_temp_bytes` | integer | `1073741824` | Task-owned temporary storage bytes; streaming does not force spooling. File input required; see [tap reader limits](../part3-distributed/tap.md#ordered-file-input). |
| `tap.offline.max_files` | integer | `1024` | Sequential file arguments; duplicate paths count separately. File input required; see [tap reader limits](../part3-distributed/tap.md#ordered-file-input). |
| `tap.offline.max_interfaces` | integer | `4096` | Aggregate active interface descriptors across open readers. File input required; see [tap reader limits](../part3-distributed/tap.md#ordered-file-input). |
| `tap.bpf_filter`               | string   | `""`      | BPF filter expression.                                                                                    |
| `tap.buffer_size`              | integer  | `10000`   | Internal packet buffer size.                                                                              |
| `tap.capture_payload_bytes` | uint64 | `67108864` | Positive retained capture input payload bytes, shared across all sources. Regular share is `floor(3 × total / 4)`; SIP uses the whole pool. Does not bound output, collectors or process RSS. |
| `tap.forwarding_payload_bytes` | uint64 | `67108864` | Positive local-source queued payload bytes through capture, detection, batch publication and synchronous processor handoff; independent parser buffers and downstream output queues are excluded. |
| `tap.sip_buffer_size`          | integer  | `0`       | SIP priority-lane capacity; `0` automatically matches `tap.buffer_size`.                                  |
| `tap.batch_size`               | integer  | `100`     | Packet batch size for internal processing.                                                                |
| `tap.batch_timeout_ms`         | integer  | `100`     | Batch timeout in milliseconds.                                                                            |
| `tap.promiscuous`              | boolean  | `false`   | Promiscuous mode for capture interfaces.                                                                  |
| `tap.enable_detection`         | boolean  | `true`    | Enable protocol detection.                                                                                |
| `tap.filter_file`              | string   | `""`      | Explicit managed filter snapshot path; see [managed storage](#managed-storage).                           |
| `tap.write_file`               | string   | `""`      | Path for unified PCAP output.                                                                             |
| `tap.command_concurrency`      | integer  | `10`      | Max concurrent command hook executions.                                                                   |
| `tap.command_timeout`          | duration | `"30s"`   | Command hook timeout.                                                                                     |
| `tap.capture.snaplen`          | integer  | `262144`  | Captured bytes per packet; range `1..1048576`, environment `LIPPYCAT_TAP_CAPTURE_SNAPLEN`.                |
| `tap.no_filter_policy`         | string   | `"deny"`  | Behavior when no filters are configured: `"allow"` captures all matching packets, `"deny"` captures none. |
| `tap.debug_listen`             | string   | `""`      | Optional pprof debug HTTP listen address. Loopback-only unless `tap.debug_allow_non_loopback` is true.    |
| `tap.debug_allow_non_loopback` | boolean  | `false`   | Allow the pprof listener to bind non-loopback addresses.                                                  |

Tap uses `--detect`, then `LIPPYCAT_TAP_ENABLE_DETECTION`, then the selected YAML `tap.enable_detection`, and defaults to `true`. Use `true` or `false`. The setting controls optional centralized classification and packet enrichment across all tap profiles. Native analyzers continue to process their configured protocols.

Tap uses `--no-filter-policy`, then `LIPPYCAT_TAP_NO_FILTER_POLICY`, then the selected YAML `tap.no_filter_policy`. The default is `deny`. The selected value must be `allow` or `deny`. An explicit `allow` applies when the effective selection has no applicable filters. Active selectors and capture authorization still apply.

For tap debug settings, `--debug-listen` and `--debug-allow-non-loopback` override `LIPPYCAT_TAP_DEBUG_LISTEN` and `LIPPYCAT_TAP_DEBUG_ALLOW_NON_LOOPBACK`, then the selected YAML values. The address must be a string and the non-loopback option accepts `true` or `false`. An empty resolved address uses `LC_PPROF_ADDR` if set. Tap validates the selected values before opening the listener.

#### Tap TLS and Serving {#tap-tls-and-serving}

| Key                                  | Type    | Default         | Description                                                                                |
| ------------------------------------ | ------- | --------------- | ------------------------------------------------------------------------------------------ |
| `tap.listen_addr`                    | string  | `":55555"`      | Listen address for hunter and TUI client connections.                                      |
| `tap.max_hunters`                    | integer | `0`             | Maximum hunter connections (0 = unlimited).                                                |
| `tap.max_subscribers`                | integer | `100`           | Maximum TUI subscriber connections (0 = unlimited).                                        |
| `tap.events.allow_sensitive_fields`  | boolean | `false`         | Permit authorized subscribers to request sensitive HTTP, SMTP, and file fields.            |
| `tap.events.allow_file_metadata`     | boolean | `false`         | Permit authorized subscribers to request file metadata; file content is never exposed.     |
| `tap.events.ingress.profile`         | string  | `"memory-only"` | Downstream event-ingress acknowledgement profile: `"memory-only"` or `"reliable"`.         |
| `tap.events.ingress.destination_id`  | string  | `""`            | Logical event custody identity served locally                                              |
| `tap.events.ingress.wal_dir`         | string  | `""`            | Recoverable event-ingress WAL directory; required for reliable ingress.                    |
| `tap.events.ingress.wal_max_bytes`   | integer | `1073741824`    | Maximum event-ingress WAL size.                                                            |
| `tap.events.ingress.max_batch_bytes` | integer | `4194304`       | Maximum accepted serialized event batch; minimum 4194304 for durable sender compatibility. |
| `tap.tls.cert_file`                  | string  | `""`            | Server TLS certificate.                                                                    |
| `tap.tls.key_file`                   | string  | `""`            | Server TLS private key.                                                                    |
| `tap.tls.ca_file`                    | string  | `""`            | CA certificate for client verification.                                                    |
| `tap.tls.client_auth`                | boolean | `false`         | Require client certificates.                                                               |
| `tap.insecure`                       | boolean | `false`         | Disable TLS for local testing. Blocked when `LIPPYCAT_PRODUCTION=true`.                    |

Tap uses explicit `--max-hunters` and `--max-subscribers` values first, then `LIPPYCAT_TAP_MAX_HUNTERS` and `LIPPYCAT_TAP_MAX_SUBSCRIBERS`, then the corresponding selected YAML values. Counts must use unsigned decimal notation. Zero preserves the existing unlimited setting for ordinary connections. Invalid values stop startup before opening listeners or starting capture.

Tap resolves `--event-spool-dir`, `--event-ingress-wal-dir` and `--event-ingress-profile` before storage setup. Their environment variables are `LIPPYCAT_TAP_EVENTS_SPOOL_DIR`, `LIPPYCAT_TAP_EVENTS_INGRESS_WAL_DIR` and `LIPPYCAT_TAP_EVENTS_INGRESS_PROFILE`. An explicit flag takes precedence over its environment variable and the corresponding selected YAML value. Directory values must be strings. An empty path is allowed when unused. An active event upstream needs a spool directory, and reliable ingress needs a WAL directory.

Tap resolves the receiver byte limits from `--event-ingress-wal-max-bytes` and `--event-ingress-max-batch-bytes` first, then `LIPPYCAT_TAP_EVENTS_INGRESS_WAL_MAX_BYTES` and `LIPPYCAT_TAP_EVENTS_INGRESS_MAX_BATCH_BYTES`, then the corresponding `tap.events.ingress` keys in the selected YAML file. Use unsigned decimal counts. The WAL limit defaults to `1073741824` bytes (1 GiB), and zero selects that default. The batch limit defaults to `4194304` bytes (4 MiB), which is also its minimum. Invalid values stop startup before the debug listener or storage opens.

TLS is enabled by default unless `tap.insecure` is true. Provide `tap.tls.cert_file` and `tap.tls.key_file` for encrypted serving.

#### Tap Upstream Forwarding {#tap-upstream-forwarding}

| Key                                  | Type     | Default                               | Description                                                                      |
| ------------------------------------ | -------- | ------------------------------------- | -------------------------------------------------------------------------------- |
| `tap.processor_addr`                 | string   | `""`                                  | Upstream processor address for forwarding captured packets.                      |
| `tap.processors`                     | list     | `[]`                                  | Ordered address strings or endpoint objects; alternative to the scalar selector. |
| `tap.failover.attempt_timeout`       | duration | `"10s"`                               | Positive deadline for each processor setup attempt.                              |
| `tap.failover.reconnect_attempts`    | integer  | `1`                                   | Active processor retries; `0` advances immediately.                              |
| `tap.failover.retry_initial`         | duration | `"1s"`                                | Positive initial endpoint retry delay before jitter.                             |
| `tap.failover.retry_max`             | duration | `"60s"`                               | Positive maximum retry delay; must not be less than the initial delay.           |
| `tap.upstream_addr`                  | string   | `""`                                  | Alias for `tap.processor_addr`.                                                  |
| `tap.forward_mode`                   | string   | `"packets"`                           | Upstream representation: `"packets"` or `"events"`.                              |
| `tap.events.fallback_to_packets`     | boolean  | `false`                               | Permit fallback only in unbound `memory-only` event mode.                        |
| `tap.events.delivery_profile`        | string   | `"reliable"`                          | Upstream event delivery: `"reliable"` or `"memory-only"`.                        |
| `tap.events.destination_id`          | string   | `""`                                  | Logical immediate receiver for event custody                                     |
| `tap.events.trusted_cert`            | string   | `""`                                  | PEM certificate pinning the receiver leaf public key                             |
| `tap.events.spool.dir`               | string   | `"/var/tmp/lippycat-tap-event-spool"` | Recoverable upstream event spool directory.                                      |
| `tap.events.spool.max_bytes`         | integer  | `1073741824`                          | Upstream event spool byte limit (0 = unlimited).                                 |
| `tap.events.spool.max_age`           | duration | `"24h"`                               | Upstream event spool age limit (0 = unlimited).                                  |
| `tap.events.spool.exhaustion_policy` | string   | `"drop_oldest"`                       | Upstream spool exhaustion behavior.                                              |

For the upstream event spool, `--event-spool-max-age` overrides `LIPPYCAT_TAP_EVENTS_SPOOL_MAX_AGE`, then `tap.events.spool.max_age` in the selected YAML file. The default is `24h`, and an explicit `0` means unlimited. Use a nonnegative Go duration such as `30m` or `2h`. Empty, invalid and nonzero values that round down to zero stop startup before the debug listener or storage opens.

`--event-spool-max-bytes` overrides `LIPPYCAT_TAP_EVENTS_SPOOL_MAX_BYTES`, then `tap.events.spool.max_bytes` in the selected YAML file. The default is `1073741824` bytes (1 GiB), and an explicit `0` means unlimited. Text values require unsigned decimal digits. Native YAML values must be nonnegative integers. Invalid values stop startup before the debug listener or storage opens.

Tap resolves upstream choices from the explicit flag, then its environment variable and the corresponding selected YAML key, then the default. The variables for `--forward-mode`, `--event-delivery-profile` and `--event-spool-exhaustion-policy` are `LIPPYCAT_TAP_FORWARD_MODE`, `LIPPYCAT_TAP_EVENTS_DELIVERY_PROFILE` and `LIPPYCAT_TAP_EVENTS_SPOOL_EXHAUSTION_POLICY`. Values are case-insensitive. The delivery profile accepts both `memory-only` and `memory_only`. Empty or invalid choices fail before debug or storage startup with a setting-specific diagnostic.

Tap packet fallback defaults to `false`. An explicit `--event-fallback-to-packets` or `--event-fallback-to-packets=false` overrides `LIPPYCAT_TAP_EVENTS_FALLBACK_TO_PACKETS`, then `tap.events.fallback_to_packets` in the selected YAML file. Fallback is available only for unbound `memory-only` event forwarding. Malformed boolean values fail before startup.

#### Tap Per-Call PCAP {#tap-per-call-pcap}

| Key                                 | Type     | Default                       | Description                                                                                           |
| ----------------------------------- | -------- | ----------------------------- | ----------------------------------------------------------------------------------------------------- |
| `tap.per_call_pcap.enabled`         | boolean  | `false`                       | Write separate PCAP files per VoIP call.                                                              |
| `tap.per_call_pcap.output_dir`      | string   | `"./pcaps"`                   | Directory for per-call PCAP files.                                                                    |
| `tap.per_call_pcap.file_pattern`    | string   | `"{timestamp}_{callid}.pcap"` | Filename pattern.                                                                                     |
| `tap.per_call_pcap.max_idle`        | duration | `"10m"`                       | Close idle per-call PCAP writers after this duration (0 disables idle close).                         |
| `tap.per_call_pcap.max_writers`     | integer  | `0`                           | Soft active-writer pressure threshold (0 = disabled). Active calls are preserved above the threshold. |
| `tap.per_call_pcap.closed_call_ttl` | duration | `"1h"`                        | Suppress duplicate close handling for completed calls for this duration.                              |

#### Tap Auto-Rotating PCAP {#tap-auto-rotating-pcap}

| Key                                 | Type     | Default                 | Description                    |
| ----------------------------------- | -------- | ----------------------- | ------------------------------ |
| `tap.auto_rotate_pcap.enabled`      | boolean  | `false`                 | Enable PCAP file rotation.     |
| `tap.auto_rotate_pcap.output_dir`   | string   | `"./auto-rotate-pcaps"` | Directory for rotated files.   |
| `tap.auto_rotate_pcap.file_pattern` | string   | `"{timestamp}.pcap"`    | Filename pattern.              |
| `tap.auto_rotate_pcap.max_size`     | string   | `"100M"`                | Max file size before rotation. |
| `tap.auto_rotate_pcap.idle_timeout` | duration | `"30s"`                 | Idle timeout before rotation.  |

Tap resolves rotating PCAP settings from explicit flags, environment, then the selected YAML file. The environment prefix is `LIPPYCAT_TAP_AUTO_ROTATE_PCAP_` with suffixes `ENABLED`, `OUTPUT_DIR`, `FILE_PATTERN`, `IDLE_TIMEOUT`, and `MAX_SIZE`. DNS, HTTP, TLS, and email enable rotation by default. Generic, VoIP, and RADIUS capture require explicit enablement. An explicit `false` disables rotation for every profile. For an enabled writer, quote the size and nonnegative Go idle duration in YAML. Size accepts decimal bytes or a `K`, `M`, `G`, or `T` binary suffix. A size of `0` selects unlimited bytes per file. Tap rejects invalid values before opening debug listeners, capture, or output stores.

#### Tap Command Hooks {#tap-command-hooks}

| Key                | Type   | Default | Description                                                 |
| ------------------ | ------ | ------- | ----------------------------------------------------------- |
| `tap.pcap_command` | string | `""`    | Command on PCAP completion. Placeholder: `%pcap%`.          |
| `tap.voip_command` | string | `""`    | Command on call end. Placeholders: `%callid%`, `%dirname%`. |

Tap resolves `--command-timeout` and `--command-concurrency` before startup. Explicit flags override `LIPPYCAT_TAP_COMMAND_TIMEOUT` and `LIPPYCAT_TAP_COMMAND_CONCURRENCY`, then the selected YAML values. Generic, VoIP, and RADIUS capture use these limits for configured PCAP and call hooks. DNS uses them for tunneling commands. Use a quoted Go duration in YAML for the timeout and a nonnegative decimal count for concurrency. Zero selects the default of 30 seconds or 10 concurrent executions, respectively.

#### Tap Virtual Interface {#tap-virtual-interface}

| Key                       | Type    | Default | Description                         |
| ------------------------- | ------- | ------- | ----------------------------------- |
| `tap.virtual_interface`   | boolean | `false` | Create a virtual network interface. |
| `tap.vif_type`            | string  | `"tap"` | Virtual interface type.             |
| `tap.vif_name`            | string  | `"lc0"` | Virtual interface name.             |
| `tap.vif_buffer_size`     | integer | `65536` | Virtual interface buffer size.      |
| `tap.vif_drop_privileges` | string  | `""`    | User to drop privileges to.         |
| `tap.vif_netns`           | string  | `""`    | Network namespace.                  |

#### Tap LI Metadata Delivery {#tap-li-metadata-delivery}

These settings require the `li` build tag. Tap supports the same X1 and X2/X3
delivery configuration as the processor; these keys control normalized protocol
metadata specifically.

| Key | Type | Default | Description |
| --- | ---- | ------- | ----------- |

#### Tap Protocol Filters {#tap-protocol-filters}

Tap supports the same protocol-specific subcommands as hunter. The configuration
keys mirror the hunter protocol filter settings. `lc tap radius` uses the
[shared RADIUS settings](../part5-advanced/radius.md#shared-flags-and-configuration):

**`tap.dns`:**

| Key                           | Type     | Default | Description                                                       |
| ----------------------------- | -------- | ------- | ----------------------------------------------------------------- |
| `tap.dns.ports`               | string   | `"53"`  | DNS ports.                                                        |
| `tap.dns.udp_only`            | boolean  | `false` | UDP-only DNS capture.                                             |
| `tap.dns.domain_pattern`      | string   | `""`    | Domain filter pattern.                                            |
| `tap.dns.domains_file`        | string   | `""`    | Domain patterns file.                                             |
| `tap.dns.detect_tunneling`    | boolean  | `true`  | Enable DNS tunneling detection.                                   |
| `tap.dns.tunneling_command`   | string   | `""`    | Command to run when DNS tunneling is detected.                    |
| `tap.dns.tunneling_threshold` | float    | `0.7`   | DNS tunneling score threshold for command execution.              |
| `tap.dns.tunneling_debounce`  | duration | `"5m"`  | Minimum time between DNS tunneling command executions per domain. |

**`tap.voip`:**

| Key                              | Type    | Default      | Description                                                                                                                                   |
| -------------------------------- | ------- | ------------ | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `tap.voip.sip_ports`             | string  | `""`         | SIP ports.                                                                                                                                    |
| `tap.voip.sip_user`              | string  | `""`         | Filter by SIP user.                                                                                                                           |
| `tap.voip.sipuser`               | string  | `""`         | Alias for `tap.voip.sip_user`.                                                                                                                |
| `tap.voip.rtp_port_ranges`       | string  | `""`         | RTP port ranges.                                                                                                                              |
| `tap.voip.udp_only`              | boolean | `false`      | Legacy UDP-only VoIP capture. The CLI flag is hidden and deprecated; prefer `tap.voip.sip_ports` and `tap.voip.rtp_port_ranges`.              |
| `tap.voip.tcp_performance_mode`  | string  | `"balanced"` | TCP performance profile for tap VoIP.                                                                                                         |
| `tap.voip.tcp_reassembly_shards` | integer | `1`          | Flow-sharded TCP assembler count. Both directions of a connection remain on one shard. Values above one are opt-in and should be benchmarked. |
| `tap.voip.pattern_algorithm`     | string  | `"auto"`     | Pattern matching algorithm: `"auto"`, `"linear"`, or `"aho-corasick"`.                                                                        |
| `tap.voip.pattern_buffer_mb`     | integer | `64`         | Pattern buffer memory in MB.                                                                                                                  |

The local user setting resolves explicit `--sip-user` (or deprecated `--sipuser`), then `LIPPYCAT_TAP_VOIP_SIP_USER`, then selected YAML `tap.voip.sip_user` (legacy `tap.voip.sipuser`), then an empty default. An explicit empty string clears the lower-precedence user setting. Conflicting aliases at the same source are rejected; the two CLI aliases cannot be supplied together. Settings are validated and detached before startup, and separate tap runs do not share a surveillance list.

#### Tap TLS Key Log {#tap-tls-key-log}

| Key                         | Type   | Default | Description                                                                              |
| --------------------------- | ------ | ------- | ---------------------------------------------------------------------------------------- |
| `tap.tls_keylog.output_dir` | string | `""`    | Directory for TLS session keys received from local capture paths, in NSS key log format. |

#### Tap VoIP Filter Acceleration {#tap-voip-filter-acceleration}

These keys are available in CUDA builds.

| Key                              | Type    | Default  | Description                                                   |
| -------------------------------- | ------- | -------- | ------------------------------------------------------------- |
| `tap.voip_filter.enabled`        | boolean | `false`  | Enable GPU-accelerated VoIP filtering.                        |
| `tap.voip_filter.gpu_backend`    | string  | `"auto"` | GPU backend: `"auto"`, `"cuda"`, `"opencl"`, or `"cpu-simd"`. |
| `tap.voip_filter.gpu_batch_size` | integer | `100`    | Batch size for GPU filter processing.                         |

For generic and VoIP capture, use the environment prefix `LIPPYCAT_HUNTER_VOIP_FILTER_` or `LIPPYCAT_TAP_VOIP_FILTER_` with `ENABLED`, `GPU_BACKEND` or `GPU_BATCH_SIZE`. An explicit CUDA flag takes precedence over the environment, followed by the configuration file and the default. Use `true` or `false` for enablement and unsigned decimal digits for the batch size. For example, `010` selects ten and `0` overrides a file value.

#### Tap Email {#tap-email-configuration}

Dedicated `tap email` resolves explicit flags, then the exact environment variables below, then the selected `tap.email.*` YAML keys, then defaults. Each selector and selected pattern file is loaded into an immutable configuration snapshot before startup; no global `email.*` setting is changed. Empty local selectors clear only their own source. Selected files must contain at least one valid pattern.

| Key                           | Default    | Description                                                             |
| ---                           | ---        | ---                                                                     |
| `tap.email.protocol`          | `"all"`    | Plaintext `smtp`, `imap`, `pop3` or `all`.                              |
| `tap.email.smtp_ports`        | `"25,587"` | SMTP server ports; requires `smtp` or `all`.                            |
| `tap.email.imap_ports`        | `"143"`    | IMAP server ports; requires `imap` or `all`.                            |
| `tap.email.pop3_ports`        | `"110"`    | POP3 server ports; requires `pop3` or `all`.                            |
| `tap.email.address_pattern`   | `""`       | Sender-or-recipient glob.                                               |
| `tap.email.sender_pattern`    | `""`       | Completed sender glob.                                                  |
| `tap.email.recipient_pattern` | `""`       | Completed recipient glob.                                               |
| `tap.email.subject_pattern`   | `""`       | Completed subject glob.                                                 |
| `tap.email.mailbox_pattern`   | `""`       | IMAP mailbox glob; requires `imap` or `all`.                            |
| `tap.email.command_pattern`   | `""`       | Completed IMAP `FETCH`/`APPEND` command glob; requires `imap` or `all`. |
| `tap.email.addresses_file`    | `""`       | Additional address patterns file.                                       |
| `tap.email.senders_file`      | `""`       | Additional sender patterns file.                                        |
| `tap.email.recipients_file`   | `""`       | Additional recipient patterns file.                                     |
| `tap.email.subjects_file`     | `""`       | Additional subject patterns file.                                       |
| `tap.email.keywords_file`     | `""`       | Subject/body keywords file; body matching requires capture opt-in.      |
| `tap.email.capture_body`      | `false`    | Enable native bounded body previews for every selected protocol.        |
| `tap.email.max_body_size`     | `65536`    | Preview bytes; `0` selects the 64 KiB default.                          |

Exact environment variables:

| Key                           | Environment variable                   |
| ---                           | ---                                    |
| `tap.email.protocol`          | `LIPPYCAT_TAP_EMAIL_PROTOCOL`          |
| `tap.email.smtp_ports`        | `LIPPYCAT_TAP_EMAIL_SMTP_PORTS`        |
| `tap.email.imap_ports`        | `LIPPYCAT_TAP_EMAIL_IMAP_PORTS`        |
| `tap.email.pop3_ports`        | `LIPPYCAT_TAP_EMAIL_POP3_PORTS`        |
| `tap.email.address_pattern`   | `LIPPYCAT_TAP_EMAIL_ADDRESS_PATTERN`   |
| `tap.email.sender_pattern`    | `LIPPYCAT_TAP_EMAIL_SENDER_PATTERN`    |
| `tap.email.recipient_pattern` | `LIPPYCAT_TAP_EMAIL_RECIPIENT_PATTERN` |
| `tap.email.subject_pattern`   | `LIPPYCAT_TAP_EMAIL_SUBJECT_PATTERN`   |
| `tap.email.mailbox_pattern`   | `LIPPYCAT_TAP_EMAIL_MAILBOX_PATTERN`   |
| `tap.email.command_pattern`   | `LIPPYCAT_TAP_EMAIL_COMMAND_PATTERN`   |
| `tap.email.addresses_file`    | `LIPPYCAT_TAP_EMAIL_ADDRESSES_FILE`    |
| `tap.email.senders_file`      | `LIPPYCAT_TAP_EMAIL_SENDERS_FILE`      |
| `tap.email.recipients_file`   | `LIPPYCAT_TAP_EMAIL_RECIPIENTS_FILE`   |
| `tap.email.subjects_file`     | `LIPPYCAT_TAP_EMAIL_SUBJECTS_FILE`     |
| `tap.email.keywords_file`     | `LIPPYCAT_TAP_EMAIL_KEYWORDS_FILE`     |
| `tap.email.capture_body`      | `LIPPYCAT_TAP_EMAIL_CAPTURE_BODY`      |
| `tap.email.max_body_size`     | `LIPPYCAT_TAP_EMAIL_MAX_BODY_SIZE`     |

Port values must be nonempty strings of distinct decimal ports from 1 through 65535. Duplicate or overlapping server ports, settings for inactive protocols, and implicit TLS ports `465`, `993`, `995` fail startup. Successful SMTP STARTTLS, POP3 STLS and IMAP STARTTLS end plaintext interpretation. Mailbox/command selectors require `imap` or `all` and apply only to completed supported IMAP messages; POP3 command filtering is unsupported.

Body capture requires a boolean; preview size requires an integer from `0` through `2147483647`, with `0` selecting `65536`. SMTP and `all` reject preview limits above `1048576` bytes because canonical SMTP analysis uses the existing shared 1 MiB application-retention envelope. Pure POP3/IMAP modes impose no additional canonical 1 MiB setting restriction; existing native retention bounds still govern admission. Canonical email events and file analysis remain SMTP-only. See [tap email](../part3-distributed/tap.md#email-tap-email) for completed selection, original custody and replay behavior.

---

## Command-Specific Settings {#command-specific-settings}

### `sniff` — Sniff Command {#sniff--sniff-command}

Settings for `lc sniff`. See [CLI Capture with `lc sniff`](../part2-local-capture/sniff.md).

| Key                         | Type     | Default  | Description                                                  |
| --------------------------- | -------- | -------- | ------------------------------------------------------------ |
| `sniff.format`              | string   | `"json"` | Output format: `"json"` or `"text"`.                         |
| `sniff.quiet`               | boolean  | `false`  | Suppress non-packet output.                                  |
| `sniff.replay_loop`         | integer  | `1`      | Number of PCAP replay passes; `0` repeats until interrupted. |
| `sniff.replay_loop_delay`   | duration | `"0s"`   | Delay between PCAP replay passes.                            |
| `sniff.virtual_interface`   | boolean  | `false`  | Replay captured packets on a virtual interface.              |
| `sniff.vif_type`            | string   | `"tap"`  | Virtual interface type.                                      |
| `sniff.vif_name`            | string   | `"lc0"`  | Virtual interface name.                                      |
| `sniff.vif_buffer_size`     | integer  | `65536`  | Virtual interface buffer size.                               |
| `sniff.vif_drop_privileges` | string   | `""`     | User to drop privileges to.                                  |
| `sniff.vif_netns`           | string   | `""`     | Network namespace.                                           |
| `sniff.vif_replay_timing`   | boolean  | `false`  | Maintain original packet timing during replay.               |
| `sniff.vif_startup_delay`   | duration | `"3s"`   | Delay before starting replay (allows interface setup).       |

### `watch` — Watch (TUI) Settings {#watch--watch-tui-settings}

Settings for `lc watch`. See [Interactive Capture with `lc watch`](../part2-local-capture/watch-local.md).

| Key                              | Type    | Default                | Description                                                                                                                       |
| -------------------------------- | ------- | ---------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `watch.buffer_size`              | integer | `10000`                | Live/remote packet ring and retained event capacity; does not limit offline packet or event completeness.                         |
| `watch.offline.backing_policy`   | string  | `source`               | Frozen per open: owned original handles (`source`) or validated private copies (`snapshot`); flag `--offline-backing-policy`.     |
| `watch.offline.session_dir`      | string  | OS temporary directory | Existing writable parent for private temporary offline sessions; flag `--offline-session-dir`.                                    |
| `watch.offline.max_disk_bytes`   | integer | `4294967296` (4 GiB)   | Positive combined sorting/dataset/query disk budget, including current and replacement sessions; flag `--offline-max-disk-bytes`. |
| `watch.offline.cache_bytes`      | integer | `67108864` (64 MiB)    | Positive cache, selected details, prefetch and in-flight read budget; not a process RSS limit; flag `--offline-cache-bytes`.      |
| `watch.offline.max_record_bytes` | integer | `8388608` (8 MiB)      | Positive maximum encoded packet record size, no larger than cache or disk budgets; flag `--offline-max-record-bytes`.             |
| `watch.offline.max_sources`      | integer | `64`                   | Simultaneous offline source files, 1–64; flag `--offline-max-sources`.                                                            |
| `watch.max_calls`                | integer | `5000`                 | Maximum VoIP calls to keep in memory.                                                                                             |
| `watch.file.tls_keylog`          | string  | `""`                   | TLS key log file for PCAP file analysis.                                                                                          |
| `watch.tls_decryption_enabled`   | boolean | `false`                | Enable TLS decryption in TUI (set automatically).                                                                                 |
| `watch.tls_keylog`               | string  | `""`                   | Path to SSLKEYLOGFILE for TLS decryption.                                                                                         |
| `watch.tls.enabled`              | boolean | `false`                | Enable TLS for remote connections.                                                                                                |
| `watch.tls.ca_file`              | string  | `""`                   | CA certificate for server verification.                                                                                           |
| `watch.tls.cert_file`            | string  | `""`                   | Client certificate for mTLS.                                                                                                      |
| `watch.tls.key_file`             | string  | `""`                   | Client key for mTLS.                                                                                                              |
| `watch.tls.skip_verify`          | boolean | `false`                | Skip TLS certificate verification (insecure).                                                                                     |
| `watch.tls.server_name_override` | string  | `""`                   | Override server name for TLS verification.                                                                                        |
| `watch.gpu.enabled`              | boolean | `false`                | Enable GPU acceleration in TUI mode.                                                                                              |
| `watch.gpu.backend`              | string  | `"auto"`               | GPU backend for TUI.                                                                                                              |
| `watch.gpu.batch_size`           | integer | `100`                  | GPU batch size.                                                                                                                   |
| `watch.nodes_highlighting`       | string  | `normal`               | Remote Nodes change cues: `normal` uses temporary accents; `quiet` keeps text and status without accents.                         |
| `watch.node_history`             | list    | `[]`                   | History of previously connected remote nodes (managed automatically).                                                             |
| `watch.filter_history`           | list    | `[]`                   | History of packet filter strings (managed automatically).                                                                         |
| `watch.call_filter_history`      | list    | `[]`                   | History of call filter strings (managed automatically).                                                                           |

---

## Remote Connection Settings {#remote-connection-settings}

### `remote` — Remote TUI Connection {#remote--remote-tui-connection}

Settings for connecting `lc watch remote` to a processor or tap node. See [Remote TUI Monitoring](../part4-administration/watch-remote.md).

| Key                      | Type    | Default | Description                                                    |
| ------------------------ | ------- | ------- | -------------------------------------------------------------- |
| `remote.processor`       | string  | `""`    | Processor address to connect to.                               |
| `remote.insecure`        | boolean | `false` | Connect without TLS (blocked when `LIPPYCAT_PRODUCTION=true`). |
| `remote.tls.cert`        | string  | `""`    | Client TLS certificate (for mTLS).                             |
| `remote.tls.key`         | string  | `""`    | Client TLS private key.                                        |
| `remote.tls.ca`          | string  | `""`    | CA certificate for server verification.                        |
| `remote.tls.skip_verify` | boolean | `false` | Skip TLS certificate verification.                             |

---

## Security Settings {#security-settings}

### `security` — API Security {#security--api-security}

| Key                         | Type    | Default | Description                                                                                                                                    |
| --------------------------- | ------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `security.api_keys.enabled` | boolean | `false` | Enable API key authentication for gRPC connections.                                                                                            |
| `security.api_keys.keys`    | list    | `[]`    | Configured API keys. Each entry includes `key`, `name`, `role`, and optional `description`. Clients send the key as gRPC metadata `x-api-key`. |

---

## Example Configuration Files {#example-configuration-files}

### Minimal: Local VoIP Capture {#minimal-local-voip-capture}

A simple configuration for capturing VoIP traffic on a single machine:

<!-- i18n:skip -->

```yaml
voip:
  sip_ports: "5060"
  rtp_port_ranges: "10000-20000"
```

Use with: `sudo lc sniff voip -i eth0` or `sudo lc tap voip -i eth0 --insecure`

### Production: Distributed Deployment {#production-distributed-deployment}

A processor node in a production distributed deployment with TLS, per-call PCAP, and command hooks:

<!-- i18n:skip -->

```yaml
processor:
  listen_addr: ":55555"
  tls:
    enabled: true
    cert_file: "/etc/lippycat/certs/server.crt"
    key_file: "/etc/lippycat/certs/server.key"
    ca_file: "/etc/lippycat/certs/ca.crt"
    client_auth: true
  per_call_pcap:
    enabled: true
    output_dir: "/var/capture/calls"
    file_pattern: "{timestamp}_{callid}.pcap"
  auto_rotate_pcap:
    enabled: true
    output_dir: "/var/capture/continuous"
    max_size: "1G"
    idle_timeout: "60s"
  max_hunters: 50
  max_subscribers: 20
  filter_file: "/etc/lippycat/filters.yaml"
  pcap_command: "gzip %pcap%"
  voip_command: "/opt/scripts/process-call.sh %callid% %dirname%"
  command_concurrency: 20
  command_timeout: "60s"
```

### High-Performance: Edge Hunter {#high-performance-edge-hunter}

A hunter node optimized for high-throughput VoIP capture with GPU acceleration:

<!-- i18n:skip -->

```yaml
hunter:
  processor_addr: "processor.internal:55555"
  interfaces:
    - "eth0"
    - "eth1"
  tls:
    enabled: true
    ca_file: "/etc/lippycat/certs/ca.crt"
  batch_size: 128
  buffer_size: 50000
  voip_filter:
    enabled: true
    gpu_backend: "cuda"
  disk_buffer:
    enabled: true
    dir: "/var/tmp/lippycat-buffer"
    max_mb: 2048

voip:
  tcp_performance_mode: "throughput"
  sip_ports: "5060"
  rtp_port_ranges: "10000-20000"
  gpu_enable: true
  gpu_backend: "cuda"
  gpu_batch_size: 2048

pcap_buffer_size: 67108864
promiscuous: true
```

For more on performance tuning, see [Performance Optimization](../part5-advanced/performance.md). For TLS certificate setup, see [Security](../part5-advanced/security.md).

## VoIP eBPF media admission {#voip-ebpf-media-admission}

The optional Linux capture optimization is configured under
`hunter.voip.rtp_ebpf` and `tap.voip.rtp_ebpf`. Only `enabled: true` activates it;
setting `mode` or `failure_policy` alone does not.

`shadow_sample_every` defaults to `1` and must be positive. It samples
approximately one in N frame identities using the same eligibility rule in the
kernel and userspace; identical copies share eligibility and every eligible copy
is counted. The option does not activate admission. Sampled outcomes and
evidence-loss categories remain distinct from exact whole-traffic counts.

| Member                      | Default   | Purpose                                                        |
| --------------------------- | --------- | -------------------------------------------------------------- |
| `enabled`                   | `false`   | Explicit activation for live VoIP capture.                     |
| `mode`                      | `enforce` | `enforce` or diagnostic `shadow`.                              |
| `failure_policy`            | `open`    | Scoped runtime `open` or `closed` behavior.                    |
| `interface_domains`         | `{}`      | Interface-to-domain mapping; unassigned interfaces share zero. |
| `endpoint_capacity`         | `40000`   | Distinct installed candidate endpoints.                        |
| `owner_capacity`            | `10000`   | Eligible call lifetime owners.                                 |
| `max_endpoints_per_owner`   | `32`      | Accepted RTP plus separate RTCP endpoints per owner.           |
| `pending_dialog_capacity`   | `10000`   | Retained unmatched dialog metadata records.                    |
| `pending_endpoint_capacity` | `40000`   | Retained metadata endpoints.                                   |
| `pending_bytes`             | `8388608` | Pending metadata accounting bound.                             |
| `pending_ttl`               | `30s`     | Pending metadata expiry.                                       |
| `replay_window`             | `2m`      | Retired identity proof protection window.                      |
| `replay_guard_capacity`     | `10000`   | Shared exact retired-proof entry bound across domains.         |
| `replay_guard_bytes`        | `2097152` | Shared retired-proof accounting bound; 128 bytes per entry.    |
| `expiration_batch`          | `256`     | Bounded expiry work per sweep.                                 |
| `retry_interval`            | `1s`      | Reconciliation interval.                                       |
| `shadow_evidence_capacity`  | `1024`    | Retained diagnostic samples.                                   |
| `missing_media_interval`    | `30s`     | Selected/answered-without-media diagnostic interval.           |

Positive resource limits and durations are required. Interface domains are below 4096. The same domain must contain related signaling and media. Explicit capture
restrictions remain effective during shadow and runtime-open admission. These
settings do not preserve pre-match RTP. See
[selective VoIP media capture](../part5-advanced/voip.md#selective-media-capture-with-ebpf)
for behavior and implementation status.

## Learned-rule configuration compatibility {#learned-rule-configuration-compatibility}

The shared learned-rule engine retains existing `hunter.voip.media_rules`, `processor.voip.media_rules` and `tap.voip.media_rules` settings, signalling/media policies and interface-domain maps. VoIP remains the only production adapter; internal UDP/TCP endpoint types do not add a public rule language or enable RADIUS subscriber capture. Existing `pending_dialog_capacity` spelling and configured resource limits remain valid.

Hunt, tap and processor preflight validate all 13 shared media-rule settings before debug listeners, stores or capture, including when `enabled` is false. `enabled` accepts a native boolean or a `true`/`false` string; `processor_id` requires a string. Counts (`max_rules`, `max_bytes`, `max_endpoints`, `max_endpoints_per_rule`, `max_subscribers`, `subscription_buffer`, `max_message_bytes`, `max_snapshot_bytes`) accept non-negative native integers or unsigned decimal strings within the platform integer range. Durations (`rule_ttl`, `max_lifetime`, `clock_uncertainty`) accept Go duration strings or integer nanoseconds. Nulls, collections, fractional values and other type conversions are rejected.

Omitted values and zero operational bounds retain their existing defaults; zero `clock_uncertainty` remains valid. Existing lifetime and cross-field bounds still apply. `subscription_buffer` must also fit channel-element allocation arithmetic for both shared and VoIP subscription types; this check does not measure available memory. Direct hunter construction validates dormant settings before acquiring resources. Publisher-specific `sources`, `trailing_grace` and `call_timeout` retain their existing validation.

Publisher `sources` must be a list of mappings with nonempty string `hunter_id` and `interface` fields. The optional `domain` and `hunter_domain` fields default to zero and accept native integers or unsigned decimal strings from `0` through `4294967295`. Booleans, fractions, signed strings, null mappings or fields, and overflow are rejected instead of being converted to another identity or domain. An explicit empty list clears the mappings; an omitted list retains the selected configuration's existing value.

Source mappings must fit `max_endpoints`, use unique hunter/interface pairs and keep one hunter observation domain mapped to one processor domain. The hunter wildcard `"*"` retains its existing meaning and conflict checks. Enabled publication requires source mappings and a processor identity matching the actual node ID when `processor_id` is supplied. Tap's processor media policy enables publication even when `enabled` was false. Empty mappings remain valid for disabled publication; configured mappings are still validated.

Publisher `trailing_grace` and `call_timeout` accept checked Go duration strings or integer nanoseconds. Zero retains the existing defaults of 5 seconds and 30 minutes respectively; negative, overflowing, fractional native values and nonzero durations below nanosecond precision are rejected. Processor and tap retain the complete checked publication configuration before debug, optional capture-admission setup or persistent ownership. Direct processor construction also validates it before opening resources. Publisher fields use the same effective configuration object; a higher-priority replacement cannot borrow omitted fields from lower-priority data.

Control and packet-evidence capability negotiation is automatic, separate from those configuration keys. Upgrade receivers and relays before typed producers; unsupported evidence paths refuse packets instead of discarding associations. See [Distributed Media Selection](../part3-distributed/media-selection.md#media-control-evidence-upgrades) for supported contracts, legacy fallback, effective installation and historical evidence behavior.

## Failover Policy and Packet Custody {#failover-policy-and-packet-custody}

The [failover and reliable delivery chapter](../part3-distributed/processor-failover.md#failover-and-reliable-delivery) describes the selector precedence, signed policies, receipt boundaries and offline initialization. Processor and tap `relay_origins` map authenticated relay IDs to explicit original hunter IDs; topology membership grants no delegation.

Optional shared policy uses `hunter.filter_policy`, `processor.filter_policy` or `tap.filter_policy`. Keys are `mode` (default processor), `owner` (default shared), `domain`, `authority`, `trusted_cert`, `state_file`, `startup` (wait, cached or local), authority-only `signing_key`, `replicas` and `sync_interval` (default 5s). Encrypted state adds `storage_protection: encrypted` and `storage_keys`; the LI owner requires them. Key references have `active: {id, file}` and optional `prior` entries. Preserve state and signing identity across restart; changing a pin or deleting a usage ledger is not migration.

The hunter's `packets` section selects `delivery_profile` (best_effort or reliable), `ack_scope` (receiver by default in reliable mode, or central), `destination_id`, `trusted_cert` and `spool`. The spool specifies `dir`, explicit `protection`, optional encryption `keys`, `max_bytes`, `max_age`, `max_record_bytes`, `max_read_bytes`, `max_records`, `max_loss_ranges` and `exhaustion_policy` (drop_oldest or drop_new). Receipt and spool settings require reliable raw packet mode; they do not configure normalized-event delivery.

Hunter raw destination access uses `--destination-access`, `LIPPYCAT_HUNTER_DESTINATION_ACCESS`, or `hunter.destination_access`, in that precedence order, followed by the `enabled` default. Values must be exactly the strings `enabled` or `blocked`. Omission preserves a saved block; explicit use requires reliable packet forwarding without event fallback, a persistent spool, a configured receiver and verified mutual TLS. See [Raw packet destination access](../part3-distributed/hunt.md#raw-packet-destination-access) for startup, fresh-grant and retention behavior.

Hunter raw-packet spool limits use the exact environment prefix `LIPPYCAT_HUNTER_PACKETS_SPOOL_` with suffixes `MAX_BYTES`, `MAX_RECORD_BYTES`, `MAX_READ_BYTES`, `MAX_AGE`, `MAX_RECORDS` and `MAX_LOSS_RANGES`. These values override the corresponding YAML `hunter.packets.spool` leaves; there are no dedicated flags. Counts require unsigned decimal text or native YAML integers. Empty, null, wrongly typed, negative and overflowing values fail before listeners, stores or capture. A valid higher-priority value can override an invalid lower-priority value. Explicit resource settings, including zero, require reliable packet delivery.

For the raw-packet spool, `max_bytes: 0` and `max_age: 0` mean unlimited retention by that limit. `max_age` otherwise requires a non-negative Go duration with explicit units; a nonzero value that rounds below one nanosecond is rejected. `max_record_bytes: 0` selects 4 MiB (maximum 32 MiB). `max_read_bytes: 0` selects the larger of 16 MiB and the record limit; an explicit read bound must cover one maximum record and cannot exceed 128 MiB. `max_records: 0` and `max_loss_ranges: 0` each select 4096, with a maximum of 65536. These are existing store limits, not delivery or performance guarantees.

Offline purge uses explicit command flags rather than runtime spool settings. Match the original storage identity, protection, keys and validation limits; administrative open disables age expiry. See [offline spool purge](../part4-administration/cli-admin.md#offline-spool-purge) for raw, hunter-event and complete upstream-root commands.

Receiver configuration is `processor.packets.receiver` or `tap.packets.receiver`: `enabled`, matching receipt `authority`, `signing_cert`, `signing_key` and `store`. The store requires `dir`, matching `destination_id`, explicit `protection`, `max_bytes`, `max_record_bytes`, `max_sessions`, `max_records` and `max_loss_ranges`; encrypted stores also require independent `keys`. Receiver custody is currently terminal-only. Relay processors use central scope and leave unconfirmed records at the source.

Optional root-level `li.handover` contains `enabled`, `lease_duration`, `allow_offline`, `clock_uncertainty` and `source_ids`. Offline LI capture defaults to disabled; ordinary shared policy has no lease. The LI-owned hunter profile requires verified mTLS, encrypted policy/raw stores, reliable raw packet delivery and a current signed finite capture policy. VoIP capture supports `signalling_policy: matched` or `none` and rejects `all`; processor media rules alone do not grant capture authority.

## Central LI selection and source export {#central-li-selection-and-source-export}

`li.task_filter_distribution_scope` accepts `distributed` (default) or `local_only`; `--li-task-filter-distribution-scope` overrides it on LI-enabled process/tap commands. `li.delivery.capture_source_metadata` is a boolean, defaults to `false`, and corresponds to `--li-delivery-capture-source-metadata`. These are root-level LI keys, separate from protocol media-rule configuration and optional call correlation.

<!-- i18n:skip -->

```yaml
li:
  task_filter_distribution_scope: local_only
  delivery:
    capture_source_metadata: true
  handover:
    enabled: true
    lease_duration: 2m
    allow_offline: false
    clock_uncertainty: 1s
    source_ids: [tap-1-local, edge-a, edge-b]
```

This fragment supplements the protected LI deployment; it does not initialize keys or stores. Include the local source ID only when that source participates, and map every eligible source/interface/domain under `processor.voip.media_rules.sources` or `tap.voip.media_rules.sources`. The remote LI profile uses signed policy version 2, scoped media grants plus exact authenticated rules, verified mTLS, encrypted policy/raw stores and reliable packet delivery. It rejects `signalling_policy: all`; media-only grants do not authorize initial SIP. See [Distributed Media Selection](../part3-distributed/media-selection.md#media-li-compatibility).

## LI delivery encoding {#li-delivery-encoding}

LI-enabled `process`, `tap`, and all tap protocol subcommands share the root-level keys below. Explicit flags override environment variables and YAML; unknown values fail startup. These independent settings remain fixed for the encoder instance.

| YAML key                            | CLI flag                              | Environment variable                         | Values                      | Default     |
| ----------------------------------- | ------------------------------------- | -------------------------------------------- | --------------------------- | ----------- |
| `li.delivery.timestamp_format`      | `--li-delivery-timestamp-format`      | `LIPPYCAT_LI_DELIVERY_TIMESTAMP_FORMAT`      | `legacy-12`, `etsi-8`       | `legacy-12` |
| `li.delivery.matched_target_format` | `--li-delivery-matched-target-format` | `LIPPYCAT_LI_DELIVERY_MATCHED_TARGET_FORMAT` | `bare`, `target-identifier` | `bare`      |

<!-- i18n:skip -->

```yaml
li:
  delivery:
    timestamp_format: legacy-12
    matched_target_format: bare
```

`etsi-8` rejects seconds outside `0..4294967295`, while allowing valid fractions within the final second. `target-identifier` emits typed XML only for one unambiguous admitted target; multi-target and untyped legacy username tasks omit optional attribute 17. Other serialization failures fail encoding without fallback. Defaults preserve existing bytes, including RADIUS attribute-17 absence. Queue and journal replay retain original encoded bytes after configuration changes or rollback. Verify receiver support before enabling either option and retain legacy support while older records remain deliverable. See [Delivery encoding and migration](../part5-advanced/lawful-interception.md#li-delivery-encoding-and-migration).

## Selective IRI policy profile {#selective-iri-policy-profile}

The root-level key `li.iri_policy_profile` selects an optional JSON fact profile for LI-enabled `process`, `tap`, and tap protocol subcommands. Its default is empty; the built-in `ETSI / IRIEvents / All` criterion needs no file. The flag `--li-iri-policy-profile` overrides `LIPPYCAT_LI_IRI_POLICY_PROFILE` and YAML. Unknown fields, duplicate keys, invalid mappings, or unsupported profile versions fail startup. Changes require a restart and renewed ADMF confirmation for policy-dependent tasks. See [Selective IRI policies](../part5-advanced/lawful-interception.md#selective-iri-policies).

## Event receiver binding settings {#event-receiver-binding-settings}

Hunter sender settings use `hunter.events.destination_id` and `hunter.events.trusted_cert`, or `LIPPYCAT_HUNTER_EVENTS_DESTINATION_ID` and `LIPPYCAT_HUNTER_EVENTS_TRUSTED_CERT`.

Hunter event access uses `--event-destination-access enabled|blocked`, `hunter.events.destination_access`, or `LIPPYCAT_HUNTER_EVENTS_DESTINATION_ACCESS`. Explicit use requires bound event forwarding to a configured processor and a persistent spool. Omitting the setting preserves a saved block; explicit `enabled` can clear only the startup block after authenticated accepted Open. See [Event destination access](../part3-distributed/hunt.md#event-destination-access).

Processor upstream settings use `processor.events.destination_id` and `processor.events.trusted_cert`, or `LIPPYCAT_PROCESSOR_EVENTS_DESTINATION_ID` and `LIPPYCAT_PROCESSOR_EVENTS_TRUSTED_CERT`. The local receiver uses `processor.events.ingress.destination_id` or `LIPPYCAT_PROCESSOR_EVENTS_INGRESS_DESTINATION_ID`.

Tap upstream settings use `tap.events.destination_id` and `tap.events.trusted_cert`, or `LIPPYCAT_TAP_EVENTS_DESTINATION_ID` and `LIPPYCAT_TAP_EVENTS_TRUSTED_CERT`. The local receiver uses `tap.events.ingress.destination_id` or `LIPPYCAT_TAP_EVENTS_INGRESS_DESTINATION_ID`.

Explicit flags override the documented environment variables, then YAML, then defaults. Both sender binding settings default to empty and must be supplied together; receiver identity also defaults to empty.

Configure `--event-destination-id` and `--event-trusted-cert` together on each sender or upstream relay. The certificate must be a single PEM certificate for the receiving service. Its SHA-256 SubjectPublicKeyInfo fingerprint pins the actual TLS peer leaf key, in addition to normal certificate verification. Route addresses may change only within the same logical destination and pinned authority. IDs contain 1–256 printable ASCII characters without whitespace.
