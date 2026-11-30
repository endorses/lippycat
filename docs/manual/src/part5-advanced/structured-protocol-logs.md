# Structured Protocol Logs {#structured-protocol-logs}

lippycat can write normalized protocol metadata beside its packet, PCAP, TUI,
virtual-interface, and LI outputs. The files use familiar Zeek stream names and
field semantics, but they are not a replacement for Zeek's analyzer and scripting
ecosystem. In particular, filtered or late-started capture produces useful
lower-bound observations rather than complete connection measurements.

## Enabling logs {#enabling-logs}

Logging is off by default. Supplying `--log-dir` enables it for `process`, `tap`,
and `sniff`; the directory is created if necessary.

For a terminal processor in a distributed deployment:

<!-- i18n:skip -->

```bash
lc process --listen :55555 --log-dir /var/log/lippycat
```

For local capture with JSONL and selected streams:

<!-- i18n:skip -->

```bash
sudo lc tap dns -i eth0 --insecure \
  --log-dir /var/log/lippycat --log-format json --log-streams conn,dns
```

For offline or live CLI capture, where packet standard output is unchanged:

<!-- i18n:skip -->

```bash
lc sniff http -r capture.pcap --log-dir ./logs --log-streams conn,http,files
```

The shared flags are:

| Flag                               |               Default | Meaning                                                                                   |
| ---------------------------------- | --------------------: | ----------------------------------------------------------------------------------------- |
| `--event-queue-size`               |               `20000` | Normalized-event queue capacity                                                           |
| `--event-drop-policy`              |            `drop_new` | Overflow policy for the normalized-event queue                                            |
| `--log-dir`                        |                 unset | Output directory; setting it enables logging                                              |
| `--log-format`                     |                 `tsv` | `tsv` or `json`                                                                           |
| `--log-streams`                    | default seven streams | Comma-separated enabled streams                                                           |
| `--log-rotate-interval`            |                  `1h` | Time between rotations; `0` disables periodic rotation                                    |
| `--log-queue-size`                 |               `10000` | Queue capacity for each stream                                                            |
| `--log-post-rotate-command`        |                 unset | Shell command run after rotation; `%log%` is the safely quoted rotated path               |
| `--log-include-http-headers`       |               `false` | Preserve arbitrary HTTP header maps in normalized events; fixed log columns do not change |
| `--log-include-email-body-preview` |               `false` | Permit captured email body previews for file analysis; potentially sensitive              |
| `--extract-files`                  |               `false` | Write bounded HTTP/SMTP file content to disk                                              |
| `--extract-files-dir`              |                 unset | Extraction directory; required when extraction is enabled                                 |
| `--extract-files-max-size`         |              `10 MiB` | Maximum bytes analyzed or extracted per file                                              |
| `--extract-files-total-size`       |             `100 MiB` | Maximum bytes extracted during the process lifetime                                       |
| `--log-emit-stage`                 |            `terminal` | `process`/`tap` only: `terminal`, `all`, or `none`                                        |

Equivalent YAML keys are `events.queue_size`, `events.drop_policy`, `logs.dir`, `logs.format`,
`logs.streams`, `logs.rotate_interval`, `logs.queue_size`, `logs.emit_stage`,
`logs.post_rotate_command`, `logs.include_http_headers`,
`logs.include_email_body_preview`, and `files.extract`,
`files.extract_dir`, `files.max_size`, and `files.total_size`.

<!-- i18n:skip -->

```yaml
events:
  queue_size: 20000
  drop_policy: drop_new
logs:
  dir: /var/log/lippycat
  format: tsv
  streams: [conn, dns, ssl, http, smtp, files, radius]
  rotate_interval: 1h
  queue_size: 10000
  emit_stage: terminal
  post_rotate_command: "gzip %log%"
  include_http_headers: false
  include_email_body_preview: false
files:
  extract: false
  extract_dir: /var/lib/lippycat/files
  max_size: 10485760
  total_size: 104857600
```

In a processor hierarchy, `terminal` prevents duplicate files by writing only on
a node that is not forwarding upstream. Use `all` deliberately to log at every
enabled stage, or `none` to suppress the file sink.

## Output encodings {#output-encodings}

TSV is the default. It writes Zeek headers (`#separator`, `#set_separator`,
`#empty_field`, `#unset_field`, `#path`, `#open`, `#fields`, and `#types`) and a
`#close` footer. Times are Unix seconds with six decimals, intervals are seconds,
booleans are `T`/`F`, and vectors/sets are comma-separated. `-` means unset,
`(empty)` means present but empty, and control bytes are `\xHH` escaped.

JSON is JSON Lines: one object per row. It uses the same field names, including
keys such as `id.orig_h`; booleans, numbers, and arrays have native JSON types.
Unset values are `null`, while present empty values are `""` or `[]`. JSON files
still use the Zeek-compatible names such as `dns.log`.

Native local analysis preserves capture timestamps before wire conversion,
including Unix epoch, explicitly timed Go-zero and dates outside the signed
nanosecond range. Untimed file records retain their synthesized source time.
Numeric logs avoid timestamp wraparound; TSV precision and ordinary JSON numeric
encoding are unchanged. Packet and event transports retain their checked limits
and reject unsupported timestamps.

The shared event-analysis runtime keeps separate live and replay expiry clocks
within its existing resource limits. Live idle timers cannot age replay
evidence; replay progress and EOF leave live state intact. Identity, connection,
DNS, DHCP, NTP, inventory and TCP state share aggregate capacities and byte
budgets. Finite local replay applies its final capture high-water after accepted
batches drain, including an excluded tail, then finalizes replay state. Between
accepted batches, processor analysis receives no separate progress for filtered-only records; the next accepted batch or final drain applies that progress. This
does not change packet selection, transport timestamps or authorization expiry.

## Streams and fields {#streams-and-fields}

All field order and types below are fixed by `internal/pkg/logschema`. `uid` is a
lippycat-generated Zeek-style connection ID. `community_id` is Community ID v1
for cross-tool joins, and `node_id` identifies the originating capture source,
not necessarily the processor writing the file. Unavailable values are unset.

### `conn.log` {#connlog}

One lifecycle summary per observed flow (expiry, eviction, or graceful shutdown).

| Fields                                                              | Zeek types                                  |
| ------------------------------------------------------------------- | ------------------------------------------- |
| `ts`, `uid`                                                         | `time`, `string`                            |
| `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`                  | `addr`, `port`, `addr`, `port`              |
| `proto`, `service`, `duration`                                      | `enum`, `string`, `interval`                |
| `orig_bytes`, `resp_bytes`                                          | `count`, `count`                            |
| `conn_state`, `local_orig`, `local_resp`, `missed_bytes`, `history` | `string`, `bool`, `bool`, `count`, `string` |
| `orig_pkts`, `orig_ip_bytes`, `resp_pkts`, `resp_ip_bytes`          | `count`, `count`, `count`, `count`          |
| `community_id`, `node_id`, `capture_scope`, `partial`               | `string`, `string`, `enum`, `bool`          |

Originator/responder orientation follows the TCP SYN when visible and otherwise
the first observed packet. Byte and packet values are observed counts. `service`
is detected application protocol; `conn_state` and `history` summarize visible
TCP behavior; local-address booleans may be unset when locality is unknown.

`capture_scope=full` means the source intended to observe the whole interface
stream. `filtered` means a BPF, protocol, target, or distributed filter narrowed
capture. It does not prove lossless delivery. `partial=true` means the connection
began before observation, a TCP SYN was not seen, only one direction was seen,
packets were known to be dropped, or accounting is otherwise incomplete. Treat
all counters and duration on partial rows as lower bounds. A `full` scope can
still be partial.

### `dns.log` {#dnslog}

One DNS transaction observation. `trans_id` is the DNS transaction ID; `rtt` is
the correlated response time. Query class/type and response code appear as both
numeric and descriptive values. `AA`, `TC`, `RD`, `RA`, and `Z` are DNS header
flags; `answers` and `TTLs` are response vectors; `rejected` marks a rejected
transaction.

| Fields                                                                   | Zeek types                                                 |
| ------------------------------------------------------------------------ | ---------------------------------------------------------- |
| `ts`, `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `proto` | `time`, `string`, `addr`, `port`, `addr`, `port`, `enum`   |
| `trans_id`, `rtt`, `query`                                               | `count`, `interval`, `string`                              |
| `qclass`, `qclass_name`, `qtype`, `qtype_name`                           | `count`, `string`, `count`, `string`                       |
| `rcode`, `rcode_name`, `AA`, `TC`, `RD`, `RA`, `Z`                       | `count`, `string`, `bool`, `bool`, `bool`, `bool`, `count` |
| `answers`, `TTLs`, `rejected`                                            | `vector[string]`, `vector[interval]`, `bool`               |
| `community_id`, `node_id`                                                | `string`, `string`                                         |

### `notice.log` {#noticelog}

Select `--log-streams notice` explicitly; the default seven streams are unchanged. This optional stream records versioned detector decisions without requiring a command hook. Schema `1` currently carries DNS tunneling evidence. `detector_node_id` and `detector_generation` identify the analysis authority; `node_id`, `uid`, and endpoints retain the actual triggering observation. `event_id` preserves delivery identity through retries and relays; it is not a promise of exactly-once file output after crashes.

Notice fields include `schema_version`, `detector`, `detector_version`, `category`, `severity`, `status`, domain/score/threshold/entropy, observation and unique-subdomain counts, bounded source addresses, and aligned evidence node/flow/timestamp vectors. `evidence_truncated`, `source_ips_truncated`, and `unique_subdomains_truncated` describe incomplete retained evidence; `evidence_redacted` identifies subscriber-policy removal. Redacted vectors are unset (`-` in TSV, `null` in JSONL), independently of truncation flags. No packet body, extracted file, or executable action is carried by a notice.

Notice logs reuse per-stream queue bounds, overflow counters, rotation, and graceful draining. Slow TUI subscribers do not control hunter capture pressure. Inspect detector suppression, dispatcher/stream loss, and sink failures separately; an absent notice is not proof that traffic was safe. Protect local notice files because explicit file logging retains sensitive evidence. See [DNS security notices](dns.md#structured-dns-security-notices) for enablement, scope, command compatibility, and capture-time bounds.

### `ssl.log` {#ssllog}

One TLS handshake observation. It includes negotiated `version`, `cipher`,
`curve`, SNI `server_name`, resumption/alert/ALPN state, establishment state,
certificate file IDs and identities, validation result, and JA3/JA3S/JA4
fingerprints. Fingerprints are common lippycat extensions, not base Zeek fields.

| Fields                                                                      | Zeek types                                       |
| --------------------------------------------------------------------------- | ------------------------------------------------ |
| `ts`, `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`             | `time`, `string`, `addr`, `port`, `addr`, `port` |
| `version`, `cipher`, `curve`, `server_name`                                 | `string`, `string`, `string`, `string`           |
| `resumed`, `last_alert`, `next_protocol`, `established`                     | `bool`, `string`, `string`, `bool`               |
| `cert_chain_fuids`, `client_cert_chain_fuids`                               | `vector[string]`, `vector[string]`               |
| `subject`, `issuer`, `client_subject`, `client_issuer`, `validation_status` | `string`, `string`, `string`, `string`, `string` |
| `ja3`, `ja3s`, `ja4`, `community_id`, `node_id`                             | `string`, `string`, `string`, `string`, `string` |

### `ssh.log` {#sshlog}

Select `ssh` explicitly with `--log-streams conn,ssh`. Each observed endpoint can produce a `banner` snapshot followed by a `complete` KEXINIT or terminal `partial` snapshot; rows count observations, not unique connections. Fields retain `role`, `role_evidence`, `status`, `reason`, banner/version/software, the ten ordered algorithm lists, and `hassh`, `hassh_algorithms`, `hassh_version`. The server role identifies a HASSHServer value in the same hash column.

Fingerprints require a complete initial cleartext KEXINIT and proven endpoint role. Client hashes use client-to-server encryption, MAC and compression lists; server hashes use the server-to-client lists. Unknown or conflicting roles retain complete algorithm evidence without a hash. Segmentation and retransmission use shared TCP reassembly on any recognized SSH port. Gaps, incomplete input, unsupported versions and resource limits remain explicit; encrypted rekeys, authentication and application content are not analyzed. Non-UTF-8 or control-bearing banners use a lossless quoted ASCII representation with `banner_escaped=true`.

SSH analysis defaults to enabled. `--ssh-analysis`, `--ssh-analysis-max-flows` and `--ssh-analysis-max-bytes` map to `events.ssh.enabled`, `events.ssh.max_flows` and `events.ssh.max_bytes`; defaults are `true`, `1024` and `33554432`. Both limits bound admitted handshake state, independently of shared TCP and output queues. Shared connection idle expiry releases state. These cleartext handshake fields are ordinary protocol metadata; no credentials or decrypted content are included. Older peers must negotiate support, report optional-kind compatibility loss, or use configured packet fallback.

SSH metadata appears in local and remote Events details and filters, including `hassh` and `role`. Offline Events retains the complete admitted metadata history after analysis revision 1 publishes; base revision 0 shows analysis pending. Live/remote Events retains its bounded history. Packet details do not gain an independent SSH metadata pipeline.

<!-- i18n:skip -->

```bash
lc sniff -r ssh.pcap --log-dir ./logs --log-streams conn,ssh
```

### `http.log` {#httplog}

One HTTP transaction observation. `trans_depth` orders transactions on a
connection. Request/response columns describe method, authority and URI,
selected standard headers, version, observed body lengths, response status and
informational response. `tags` and `proxied` carry analyzer/proxy annotations;
file vectors join to `files.log`. `password` is not collected by default.

| Fields                                                          | Zeek types                                                |
| --------------------------------------------------------------- | --------------------------------------------------------- |
| `ts`, `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p` | `time`, `string`, `addr`, `port`, `addr`, `port`          |
| `trans_depth`, `method`, `host`, `uri`, `referrer`, `version`   | `count`, `string`, `string`, `string`, `string`, `string` |
| `user_agent`, `origin`, `request_body_len`, `response_body_len` | `string`, `string`, `count`, `count`                      |
| `status_code`, `status_msg`, `info_code`, `info_msg`            | `count`, `string`, `count`, `string`                      |
| `tags`, `username`, `password`, `proxied`                       | `set[enum]`, `string`, `string`, `vector[string]`         |
| `orig_fuids`, `orig_filenames`, `orig_mime_types`               | `vector[string]`, `vector[string]`, `vector[string]`      |
| `resp_fuids`, `resp_filenames`, `resp_mime_types`               | `vector[string]`, `vector[string]`, `vector[string]`      |
| `community_id`, `node_id`                                       | `string`, `string`                                        |

### `smtp.log` {#smtplog}

One SMTP transaction observation. It records transaction depth, HELO and envelope
sender/recipients, selected message headers and routing hops, last server reply,
TLS state, attachment file IDs, and webmail classification. It does not log the
message body.

| Fields                                                          | Zeek types                                                 |
| --------------------------------------------------------------- | ---------------------------------------------------------- |
| `ts`, `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p` | `time`, `string`, `addr`, `port`, `addr`, `port`           |
| `trans_depth`, `helo`, `mailfrom`, `rcptto`                     | `count`, `string`, `string`, `set[string]`                 |
| `date`, `from`, `to`, `cc`, `reply_to`                          | `string`, `string`, `set[string]`, `set[string]`, `string` |
| `msg_id`, `in_reply_to`, `subject`, `x_originating_ip`          | `string`, `string`, `string`, `addr`                       |
| `first_received`, `second_received`, `last_reply`, `path`       | `string`, `string`, `string`, `vector[string]`             |
| `user_agent`, `tls`, `fuids`, `is_webmail`                      | `string`, `bool`, `vector[string]`, `bool`                 |
| `community_id`, `node_id`                                       | `string`, `string`                                         |

### `files.log` {#fileslog}

One bounded HTTP entity or SMTP attachment observation. `fuid` is the file ID;
`source` names the carrying protocol; `depth` and `parent_fuid` describe nesting;
`analyzers` describes processing. Size and loss columns report observed,
declared, missing, and overflow bytes. Hashes cover the recovered bytes;
`hash_complete` is true only when those bytes are known to represent the entire
decoded entity. A false value means the hashes identify an observed prefix and
must not be compared as whole-file hashes. `extracted` is set only when explicit
extraction succeeds.

| Fields                                                                     | Zeek types                                                   |
| -------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `ts`, `fuid`, `uid`, `source`, `depth`, `analyzers`                        | `time`, `string`, `string`, `string`, `count`, `set[string]` |
| `mime_type`, `filename`, `duration`, `local_orig`, `is_orig`               | `string`, `string`, `interval`, `bool`, `bool`               |
| `seen_bytes`, `total_bytes`, `missing_bytes`, `overflow_bytes`, `timedout` | `count`, `count`, `count`, `count`, `bool`                   |
| `parent_fuid`, `md5`, `sha1`, `sha256`, `hash_complete`, `extracted`       | `string`, `string`, `string`, `string`, `bool`, `string`     |
| `community_id`, `node_id`                                                  | `string`, `string`                                           |

### `known_hosts.log` {#known-hosts-log}

One scoped host observation when a completed TCP handshake or bidirectional UDP
traffic first supplies sufficient evidence. The event kind is `known_host`; select
`known_hosts` in `--log-streams` to write it to `known_hosts.log`.

| Fields                                                                   | Zeek types                                               |
| ------------------------------------------------------------------------ | -------------------------------------------------------- |
| `ts`, `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `proto` | `time`, `string`, `addr`, `port`, `addr`, `port`, `enum` |
| `host`, `evidence`                                                       | `addr`, `enum`                                           |
| `community_id`, `node_id`, `capture_scope`, `partial`                    | `string`, `string`, `enum`, `bool`                       |

`host` is the observed inventory subject, which may be either endpoint of the
qualifying connection. The `id.orig_*` and `id.resp_*` fields retain that
connection's endpoints; they are not rewritten to make the subject the originator.
Host evidence is `tcp_handshake` or `udp_bidirectional`. A connection may yield
separate records for both eligible hosts.

### `known_services.log` {#known-services-log}

One scoped responder/service observation. The event kind is `known_service`;
select `known_services` in `--log-streams` to write it to `known_services.log`.

| Fields                                                                   | Zeek types                                               |
| ------------------------------------------------------------------------ | -------------------------------------------------------- |
| `ts`, `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `proto` | `time`, `string`, `addr`, `port`, `addr`, `port`, `enum` |
| `host`, `port`, `transport`, `service`, `evidence`                       | `addr`, `port`, `enum`, `string`, `enum`                 |
| `community_id`, `node_id`, `capture_scope`, `partial`                    | `string`, `string`, `enum`, `bool`                       |

`host` and `port` identify the proven responder. `transport` is `tcp` or `udp`,
and `service` is a stable lowercase protocol identifier. TCP service observations
currently cover analyzed `http`, `tls`, and `smtp` with `tcp_handshake` evidence.
UDP service observations cover successfully associated `dns`, `ntp`, and eligible
`dhcp` exchanges, with `dns_exchange`, `ntp_exchange`, or `dhcp_exchange` evidence.
A port number or bidirectional UDP traffic alone does not identify a service.

Both inventory streams are opt-in; enabling inventory analysis alone does not
create log files. For an offline inventory in JSONL:

<!-- i18n:skip -->

```bash
lc sniff -r network.pcap --inventory \
  --log-dir ./logs --log-format json --log-streams known_hosts,known_services
```

Inventory emits a record as soon as evidence qualifies. It suppresses repeated observations of the same host or service in the same scope during the configured retention window (default `24h`). Expiry, capacity eviction or a new capture scope can produce another record.

In live hunter and tap event analysis, the local capture clock controls how long a DHCP or NTP request can match a reply and when the same host or service can appear in inventory again. A reply timestamped before its request cannot establish a match. At the configured deadline the association expires. Events retain the physical capture times. Packets received from another node and packets read from a file advance separate clocks.

File replay measures connection and TCP reassembly inactivity from the furthest capture time the pass has reached. For example, with a ten-second idle timeout, a connection starts at second 0 and another flow advances the pass to second 8. An accepted segment from the first connection arrives next with timestamp 5. The connection is still available at second 16. Events keep the packets’ recorded times.

Reprocessing a file with `sniff` or `watch` uses a new event producer identity for this analysis revision. Repeated runs with the same input and policy still produce the same identity.

During file replay, a qualifying DHCP retransmission refreshes an existing request using the furthest capture time the pass has reached. A reply with an earlier capture timestamp than the request still fails association. A late retry cannot restore an expired association. Duplicate NTP requests do not extend their association lifetime.

Inventory retains the qualifying connection's `uid`, `community_id`, `node_id`,
`capture_scope`, and `partial` values. Positive host/service evidence does not
make partial capture complete. For subject filtering, state limits, remote event
privacy, and TUI visibility, see
[Inventory evidence and policy](#inventory-evidence-policy) and
[Privacy and compatibility](#network-privacy-compatibility).

## Rotation and operations {#rotation-and-operations}

### Remote event transport and TUI retention {#remote-event-transport-and-tui-retention}

Hunters and taps can forward normalized records with `--forward-mode=events`.
The receiver gains events, not original packets: upstream PCAP writing,
virtual-interface injection, and analysis needing packet bytes are unavailable.
A tap can retain local PCAP while forwarding events when both are needed.

Event transport negotiates API and semantic compatibility. Packet forwarding is
the legacy-compatible default; `--event-fallback-to-packets` permits an explicit,
logged fallback. Reliable mode uses bounded producer spooling and processor
ingress WAL, while memory-only mode is not crash-durable.

TUI event subscription version 1 is live-only and provides no replay. Its
transport-loss count represents gaps or omissions before display. The separate
local-eviction count represents received events aged out of the bounded TUI ring
and does not indicate transport loss.

Each enabled stream has a bounded, non-blocking queue and a single writer. A
full event or stream queue drops new work and increments counters; periodic
warnings summarize drops. Processor flow control considers sustained event and
log queue pressure, including each dispatcher sink queue, but no logging
configuration can guarantee lossless output. `events.drop_policy` currently
accepts `drop_new`; unsupported policies fail during initialization.

HTTP and SMTP file analysis requires body bytes at the capture analyzer. For a
distributed deployment, start the relevant hunter protocol command with
`--capture-body` and an appropriate `--max-body-size`; the processor cannot
retroactively recover bodies that a hunter omitted. SMTP MIME parsing is also
privacy-gated by `--log-include-email-body-preview`. HTTP headers and email body
previews remain disabled unless their respective opt-in flags are set.

Generic event analysis charges SMTP MIME workspace, attachment buffers and
synchronous file analysis to `events.reassembly.max_retained_bytes`. It validates
the message before publishing files and processes one attachment at a time.
Resource refusal suppresses file output and increments reservation refusal
counters separately from malformed MIME and packet loss. Queued events, extracted
artifacts and extraction deduplication have separate ownership; this allowance
does not cap process memory.

Generic TLS reconstruction uses the same allowance for copied handshake bytes,
record headers, sequence ranges, capture context and parser/fingerprint workspace
through synchronous event emission. Admission refusal stops the affected
generation; a new TCP SYN is required to start a successor. Fully consumed and
terminal storage is released. Queued events have separate ownership, and existing
TLS field availability and fingerprint formats are unchanged.

Active files are named `conn.log`, `dns.log`, and so on. At the configured
interval, an active file is closed and renamed, for example to
`conn-2026-08-22-14-30-00.log`, then a new active file is opened on the next
record. Graceful `SIGINT`/`SIGTERM` shutdown drains queues, flushes records, and
writes TSV footers. `SIGKILL`, a crash, or a full filesystem cannot do so.

The post-rotate command is run asynchronously through `/bin/sh`; every `%log%`
placeholder is replaced by a shell-quoted path. For example:

<!-- i18n:skip -->

```bash
lc process --log-dir /var/log/lippycat \
  --log-post-rotate-command 'gzip %log%'
```

The command is privileged exactly like the lippycat process. Use a fixed,
administrator-controlled command, avoid secrets in arguments, and monitor hook
failure logs. Retention and disk-space management remain operator responsibilities.

## SIEM ingestion examples {#siem-ingestion-examples}

For JSONL, point an agent at `/var/log/lippycat/*.log`, parse one JSON object per
line, and use the filename as the dataset. Example Vector source/transform:

<!-- i18n:skip -->

```toml
[sources.lippycat]
type = "file"
include = ["/var/log/lippycat/*.log"]
read_from = "beginning"

[transforms.lippycat_json]
type = "remap"
inputs = ["lippycat"]
source = '''
. = parse_json!(.message)
'''
```

For TSV, use an input/parser that understands Zeek headers and rotated files.
Filebeat's Zeek module or a Zeek-aware Vector/Fluent Bit pipeline is appropriate;
do not treat header lines as data. Preserve `uid`, `community_id`, and `node_id`
as exact strings. Because `uid` is local to one observed flow lifecycle,
`community_id` is the preferred cross-product join key; include time and
`node_id` when resolving collisions or repeated connections.

## Privacy and security {#privacy-and-security}

Structured logs can contain personal data: IP addresses, DNS names, SNI, URLs,
email addresses and subjects, user agents, filenames, certificate identities,
and stable flow identifiers. Query strings and paths may contain credentials or
tokens. Restrict directory permissions, encrypt storage and transport, define a
retention policy, and collect only streams justified by the monitoring purpose.

Conservative defaults keep logging and extraction disabled, omit arbitrary HTTP
headers, bound all file analysis/extraction, and never put packet payloads,
HTTP/email bodies, RTP/media, or extracted bytes in metadata log rows. Enabling
file extraction creates separate content files and requires correspondingly
stronger access controls. Structured file settings do not authorize LI delivery;
LI metadata remains independently gated by build, runtime, active task, target,
and delivery profile.

## RADIUS observations {#radius-observations}

`lc sniff radius -r radius.pcap --log-dir ./logs --log-streams radius` selects
the additive version-1 RADIUS observation stream. Each valid selected message
has its own record; attributes use ordered allowlisted hexadecimal instances.
Dedicated `sniff radius` applies ordinary selection before writing logs and shares
the same observation/scope with CLI and packet outputs, without duplicate
validation counts.
Credentials, authenticators, task evidence and unknown attributes are omitted
from routine logs. PCAP and X2 retain their separate byte-output contracts.
See [RADIUS operations](radius.md) for selection, scope, state and counters.

## DHCP, NTP, and local inventories {#network-observations}

The default selection remains `conn,dns,ssl,http,smtp,files,radius`. Four additional
streams are opt-in: `dhcp`, `ntp`, `known_hosts`, and `known_services`. Select them
with `--log-streams`; no new protocol subcommands are needed. Typed DHCP/NTP
observations are also available to event subscribers and the TUI when file
logging is disabled.

<!-- i18n:skip -->

```bash
lc sniff -r network.pcap --log-dir ./logs --log-streams dhcp,ntp
sudo lc tap -i eth0 --insecure --inventory \
  --inventory-local-cidrs 192.0.2.0/24,2001:db8::/32 \
  --log-dir ./logs --log-streams dhcp,ntp,known_hosts,known_services
```

### Message records and association {#network-message-records}

DHCP and NTP write one record per accepted message, including protocol
retransmissions. Unlike Zeek transaction/session aggregation, a response adds a
new record and never rewrites or consumes a request. The envelope retains the
observed UDP endpoints, flow UID, Community ID, capture scope, and source.
Association IDs supply separate bounded exchange context; transport retries
retain their original delivery identity and are deduplicated at ingress.

DHCP covers DHCPv4 message types 1–8, including decline, release, and inform.
DHCPv6 and bare BOOTP are excluded from this log; BOOTP detection remains
available. Records keep next-server and server-identifier addresses separate.
Hardware/client identifiers use hexadecimal output, never assumed printable
text. Missing options are unset; a present zero lease remains zero. Repeated
options and overloaded option areas are validated within bounded readers.
Malformed accepted messages expose `partial` and, for incomplete input,
`truncated`; unknown and vendor option bytes are not logged.

DHCP association separates capture authority/epoch/source, client identity,
transaction ID, relay context, and server distinctions. It never joins clients
using transaction ID alone or manufactures one flow UID across broadcasts and
address changes. Association expiry or eviction does not suppress the current
message. No complete lease history is promised.

NTP covers time-message modes 1–5. Control/private modes, NTS analysis,
authentication, clock-quality conclusions, and client clock-offset calculations
are excluded. Signed poll/precision and root delay retain their signed values;
root dispersion and raw 32.32 timestamps retain exact wire values. Raw timestamps
are hexadecimal strings. Zero timestamps are unavailable; nonzero conversions
use the era nearest capture time. Reference IDs remain four raw bytes because
their interpretation depends on version and stratum.

NTP client/server association requires matching scope, reversed endpoints, and
the echoed request timestamp. Duplicate timestamps are ambiguous. Unmatched,
broadcast, and symmetric messages still produce records. Both protocols use
`request`, `unique`, `missing`, `ambiguous`, `expired`, `capacity_suppressed`, and
`not_applicable` association states; these states never claim authentication.

### Inventory evidence and policy {#inventory-evidence-policy}

Inventory events are enabled by default for all observed eligible unicast hosts
and services. Disable them with `--inventory=false`, or optionally restrict
subjects with IPv4/IPv6 `--inventory-local-cidrs`. CIDRs do not restrict packet
capture. Only explicitly configured CIDRs classify connection endpoints as local;
an empty list does not mark every observed address as local, and private space
is not implicitly local. Unspecified, multicast, and broadcast subjects are
excluded. Inventory log streams remain opt-in and require a compatible local
policy or compatible inventory-producing event sources. Configure hunters through
their normal configuration path; processors do not distribute this policy to them.

Inventory enablement is an analysis policy, not an output request. Consumerless
`sniff` creates no optional event runtime; structured logs, an explicit event sink,
or requested file extraction activate it. Ordinary protocol decoding, selection,
and packet output remain available without that runtime. Other topologies retain
their own event consumers and lifecycle. The YAML equivalent of
`--inventory=false` is `events.inventory.enabled: false`. CIDRs scope inventory
subjects, not packet capture or the cost of connection and protocol analysis.

Known hosts require an observed completed TCP handshake or both UDP directions.
Known services additionally require a reliably oriented responder, responder
port, and protocol supported by actual analysis. A lone SYN, destination address,
DHCP offer, port hint, or cached protocol label is insufficient. UDP service
records require a decoded, successfully associated DNS, NTP, or eligible DHCP
exchange. Ambiguous responders and broadcast/relay client-service guesses are
omitted. Evidence values are `tcp_handshake`, `udp_bidirectional`,
`dns_exchange`, `ntp_exchange`, and `dhcp_exchange`.

Inventory events emit as soon as the required packet evidence is available,
without waiting for connection expiry. Ordinary connection summaries retain their
existing expiry, eviction, EOF, reset, or close behavior. In remote packet mode,
the TUI derives inventory events locally from received packets; use the All view
and filter for `known` to find them. The qualifying connection supplies the
envelope; the separate `host` field is the subject. Partial capture remains
visible. Event ingress and hierarchy relays forward source-derived inventory
events without deriving a second copy.

Host deduplication includes scope and address; service keys also include
responder port, transport, and protocol. Scope separates origin nodes,
producer/capture epochs, and interfaces or offline inputs. The first qualifying
observation in the retention window emits; expiry or eviction permits later
re-emission. This is a bounded observation inventory, not permanent asset
identity. Entry and accounted-byte limits apply globally and per scope.

Capture-time watermarks never move backward, including offline replay; late
input cannot revive expired state. Reset clears association/dedup state, and
EOF/close drain connection summaries. Offline identity includes effective policy
and analysis revision; live policy changes require a producer-session boundary.
Invalid CIDRs and zero/negative state caps or timeouts fail validation. Disabled
inventory retains no inventory state. Association pressure, event loss, and TUI
ring eviction have distinct counters. See the
[shared settings](../appendices/config-reference.md#network-observation-settings)
and [flags](../appendices/command-reference.md#network-observation-flags).

### Privacy and compatibility {#network-privacy-compatibility}

DHCP hardware/client identifiers, hostname, and domain require both a subscriber
request for sensitive fields and server permission through
`--event-allow-sensitive-fields`. Inventory subject/service details use the same
policy: unauthorized inventory events are omitted with explicit policy-loss
accounting. Projection does not mutate shared events or disable internal
correlation. NTP header metadata requires no additional sensitive-field opt-in.
Explicitly selected local logs include these sensitive fields; restrict file
access, storage, and retention.

The four kinds extend event API version 1 without renumbering existing kinds or
changing the semantic profile. Supported kinds are distinct from configured
consumer requirements. Older peers can continue existing workloads when new
kinds are optional, with explicit compatibility-loss reporting for omissions.
Required unavailable streams reject negotiation or use explicitly configured
packet fallback; they never silently succeed with missing output. Existing
spool/WAL acknowledgement and unknown-field preservation rules still apply.
