# CLI Capture with `lc sniff` {#cli-capture-with-lc-sniff}

`lc sniff` is the foundation of lippycat — a CLI packet capture tool analogous to tcpdump or tshark, but with built-in protocol analysis and VoIP awareness.

## Your First Capture {#your-first-capture}

### Selecting an Interface {#selecting-an-interface}

First, find out which interfaces are available:

<!-- i18n:skip -->

```bash
lc list interfaces
```

This shows capture interfaces with their type, operational state, and IP addresses, including loopback, VPN/tunnel interfaces, and interfaces that are down. A default-route hint, when available, helps identify the host's outgoing interfaces. Pick the interface connected to the network you want to monitor. Use `--json` for structured metadata or `--names` for one interface name per line.

> **Tip**: Use `lc list interfaces --all` to include recognized bridges, container/VM links, and special capture sources hidden from the default view. Use `--check` to briefly test capture access without promiscuous mode or reading packets; special capture sources are skipped. Listing alone does not test permissions.

### Basic Capture {#basic-capture}

Start capturing on an interface:

<!-- i18n:skip -->

```bash
sudo lc sniff -i eth0
```

The default interface is `any` (all interfaces). You can specify multiple interfaces with comma separation:

<!-- i18n:skip -->

```bash
sudo lc sniff -i eth0,eth1
```

Press `Ctrl+C` to stop. lippycat prints a summary of packets captured.

### Output Format {#output-format}

`lc sniff` prints each captured packet to stdout as one line of JSON. This makes it easy to pipe into `jq`, `grep`, or other tools. Switch to text format for human-readable output:

<!-- i18n:skip -->

```bash
sudo lc sniff -i eth0 --format text
```

See [Working with JSON Output](#working-with-json-output) for piping, filtering, and saving packet output.

Use `-q` (quiet mode) to suppress packet output for better performance when you only need PCAP file output.

### Basic Filtering {#basic-filtering}

Use BPF filters with `-f` / `--filter` to focus on specific traffic (see [Appendix C: BPF Filter Reference](../appendices/bpf-reference.md) for the full syntax):

Only capture DNS traffic:

<!-- i18n:skip -->

```bash
sudo lc sniff -i eth0 -f "port 53"
```

Capture traffic to or from a specific host:

<!-- i18n:skip -->

```bash
sudo lc sniff -i eth0 -f "host 10.0.0.1"
```

Only capture TCP traffic on port 5060 (SIP):

<!-- i18n:skip -->

```bash
sudo lc sniff -i eth0 -f "tcp port 5060"
```

Combine conditions:

<!-- i18n:skip -->

```bash
sudo lc sniff -i eth0 -f "host 10.0.0.1 and port 5060"
```

### Promiscuous Mode {#promiscuous-mode}

By default, the interface only captures traffic destined for your machine. Enable promiscuous mode to see all traffic on the segment:

<!-- i18n:skip -->

```bash
sudo lc sniff -i eth0 -p
```

### Reading from PCAP Files {#reading-from-pcap-files}

Analyze existing PCAP files instead of live interfaces:

<!-- i18n:skip -->

```bash
lc sniff -r capture.pcap
```

No elevated privileges needed for reading files.

Keep input files unchanged while reading them. Direct file readers check the
opened file and its named path for changes in identity, size or modification
time, including at end of file. Replacement, removal or a detected edit stops
reading with an explicit error; packets already delivered by a streaming reader
remain delivered. These metadata checks are not a cryptographic snapshot and
cannot detect every edit that restores the original metadata.

### Structured protocol logs {#structured-protocol-logs}

Set `--log-dir` to write normalized protocol files while retaining the existing
packet output on stdout. These parent flags work on every protocol subcommand:

<!-- i18n:skip -->

```bash
lc sniff http -r capture.pcap --log-dir ./logs --log-streams conn,http,files
```

Logging is off by default. Output is Zeek-style TSV by default, or JSONL with
`--log-format json`. Queues are bounded, so heed drop warnings and use graceful
shutdown to flush files. See [Structured Protocol Logs](../part5-advanced/structured-protocol-logs.md)
for all schemas, flags, rotation, completeness semantics, and privacy guidance.

## Working with JSON Output {#working-with-json-output}

All protocol analyzers share the same JSON output structure based on `PacketDisplay`. Every packet has common fields (timestamp, source/destination IP and port, protocol, length) plus an optional protocol-specific metadata object (`VoIPData`, `DNSData`, `TLSData`, `HTTPData`, `EmailData`, or `RADIUSData`).

### stdout/stderr Separation {#stdoutstderr-separation}

lippycat follows Unix conventions: packet data goes to stdout, log messages go to stderr. This means you can pipe packet data cleanly while still seeing logs:

Pipe packets to `jq` while keeping logs visible on the terminal:

<!-- i18n:skip -->

```bash
sudo lc sniff dns -i eth0 | jq '.DNSData.QueryName'
```

Redirect logs to a file and pipe packets to processing:

<!-- i18n:skip -->

```bash
sudo lc sniff dns -i eth0 2>dns-capture.log | jq '.DNSData.QueryName'
```

Discard logs entirely:

<!-- i18n:skip -->

```bash
sudo lc sniff dns -i eth0 2>/dev/null | jq '.DNSData.QueryName'
```

### Cross-Protocol Analysis {#cross-protocol-analysis}

Because all protocols share the same base fields, you can capture without a protocol subcommand and filter by protocol-specific metadata in `jq`:

Capture general traffic, then filter for DNS and TLS:

<!-- i18n:skip -->

```bash
sudo lc sniff -i eth0 2>/dev/null | \
  jq -r 'if .DNSData then
    "DNS: " + .DNSData.QueryName
  elif .TLSData then
    "TLS: " + (.TLSData.SNI // "no-sni")
  else empty end'
```

### Saving and Replaying {#saving-and-replaying}

Combine JSON output with PCAP writing for both structured analysis and full packet fidelity:

Write PCAP and JSON simultaneously:

<!-- i18n:skip -->

```bash
sudo lc sniff dns -i eth0 -w dns-traffic.pcap 2>/dev/null > dns-analysis.jsonl
```

Replay the PCAP later with a different protocol analyzer:

<!-- i18n:skip -->

```bash
lc sniff tls -r dns-traffic.pcap
```

The PCAP file contains the raw packets and can be re-analyzed with any protocol subcommand or opened in Wireshark.

### Repeated Replay {#repeated-replay}

Use `--replay-loop N` to read the input files N times. The default is `1`; `0` repeats until interrupted. `--replay-loop-delay` adds a delay between passes and defaults to `0s`. Both options work with `lc sniff` and every protocol subcommand, and require PCAP input files.

<!-- i18n:skip -->

```bash
lc sniff -r capture.pcap --replay-loop 3
lc sniff dns -r capture.pcap --replay-loop 0 --replay-loop-delay 1s
```

Multiple input files are merged in timestamp order on every pass. Output sinks and the virtual interface stay open across passes. Raw PCAP output preserves packet bytes and capture timestamps; per-call VoIP files accumulate all passes, with TCP SIP output reconstructing complete-message frames as usual. Protocol analysis and replay timing restart for each pass. A continuous loop stops with an error if a pass contains no packets matching the capture filter.

For a continuously running traffic demonstration, enable a virtual interface and original packet timing. Attach a viewer to `lc0` during the startup delay, then stop replay with Ctrl+C. Startup, packet timing, and inter-pass waits can all be interrupted.

<!-- i18n:skip -->

```bash
sudo lc sniff -r capture.pcap --replay-loop 0 \
  --virtual-interface --vif-replay-timing --vif-startup-delay 10s
```

Original packet timing is applied to virtual-interface injection. Without `--vif-replay-timing`, file replay runs as quickly as processing allows. Packets observed on the virtual interface have current kernel timestamps.

If setting up the requested virtual interface fails for lack of permission, replay stops before processing packets and the command returns a nonzero exit status. Creating the interface requires `CAP_NET_ADMIN`; use `sudo` or grant the binary the required capability.

## Protocol Modes {#protocol-modes}

`lc sniff` has protocol-specific subcommands that enable deep analysis. Each adds protocol-aware filtering, correlation, and output.

### DNS Analysis {#dns-analysis}

<!-- i18n:skip -->

```bash
sudo lc sniff dns -i eth0
```

Captures DNS queries and responses with query/response correlation and response time tracking.

**Key flags:**

| Flag                 | Default | Description                                      |
| -------------------- | ------- | ------------------------------------------------ |
| `--domain`           | —       | Filter by domain pattern (glob: `*.example.com`) |
| `--domains-file`     | —       | Load domain patterns from file                   |
| `--dns-port`         | `53`    | DNS port(s), comma-separated                     |
| `--udp-only`         | `false` | Capture UDP DNS only (skip TCP)                  |
| `--track-queries`    | `true`  | Query/response correlation with RTT              |
| `--detect-tunneling` | `true`  | DNS tunneling detection via entropy analysis     |

### TLS Inspection {#tls-inspection}

<!-- i18n:skip -->

```bash
sudo lc sniff tls -i eth0
```

Analyzes TLS handshakes without decrypting traffic. Extracts SNI, certificate details, cipher suites, and TLS fingerprints.

**Key flags:**

| Flag                  | Default | Description                                   |
| --------------------- | ------- | --------------------------------------------- |
| `--sni`               | —       | Filter by SNI pattern (glob: `*.example.com`) |
| `--sni-file`          | —       | Load SNI patterns from file                   |
| `--ja3`               | —       | Filter by JA3 fingerprint hash                |
| `--ja3s`              | —       | Filter by JA3S fingerprint hash               |
| `--ja4`               | —       | Filter by JA4 fingerprint                     |
| `--tls-port`          | `443`   | TLS port(s), comma-separated                  |
| `--track-connections` | `true`  | ClientHello/ServerHello correlation           |

Each fingerprint flag has a corresponding `-file` variant for bulk loading from files.

### HTTP Capture {#http-capture}

<!-- i18n:skip -->

```bash
sudo lc sniff http -i eth0
```

Reconstructs HTTP request/response pairs from TCP streams with RTT measurement.

**Key flags:**

| Flag               | Default                  | Description                                      |
| ------------------ | ------------------------ | ------------------------------------------------ |
| `--host`           | —                        | Filter by host pattern (glob)                    |
| `--path`           | —                        | Filter by URL path pattern (glob)                |
| `--method`         | —                        | Filter by HTTP methods (`GET,POST`)              |
| `--status`         | —                        | Filter by status codes (`404`, `4xx`, `400-499`) |
| `--user-agent`     | —                        | Filter by User-Agent pattern                     |
| `--content-type`   | —                        | Filter by Content-Type pattern                   |
| `--capture-body`   | `false`                  | Enable body capture for keyword matching         |
| `--max-body-size`  | `65536`                  | Max body size in bytes                           |
| `--http-port`      | `80,8080,8000,3000,8888` | HTTP port(s)                                     |
| `--tls-keylog`     | —                        | SSLKEYLOGFILE path for HTTPS decryption          |
| `--track-requests` | `true`                   | Request/response correlation with RTT            |

Each pattern flag has a corresponding `-file` variant for bulk loading (e.g., `--hosts-file`, `--paths-file`). Bulk keyword matching uses the Aho-Corasick algorithm via `--keywords-file`.

### Email Monitoring {#email-monitoring}

<!-- i18n:skip -->

```bash
sudo lc sniff email -i eth0
```

Captures SMTP, IMAP, and POP3 sessions with session tracking.

**Key flags:**

| Flag               | Default      | Description                                   |
| ------------------ | ------------ | --------------------------------------------- |
| `--address`        | —            | Filter by email address (sender OR recipient) |
| `--sender`         | —            | Filter by sender address (MAIL FROM)          |
| `--recipient`      | —            | Filter by recipient address (RCPT TO)         |
| `--subject`        | —            | Filter by subject pattern                     |
| `--protocol`       | `all`        | Protocol: `smtp`, `imap`, `pop3`, `all`       |
| `--smtp-port`      | `25,587,465` | SMTP port(s)                                  |
| `--imap-port`      | `143,993`    | IMAP port(s)                                  |
| `--pop3-port`      | `110,995`    | POP3 port(s)                                  |
| `--capture-body`   | `false`      | Enable body capture                           |
| `--track-sessions` | `true`       | Session tracking and correlation              |

Body preview capture is opt-in and requires `--protocol smtp` or `--protocol pop3`; enabling it with `imap` or `all` is rejected before capture. `email.capture_body` requires a boolean, and `email.max_body_size` accepts integers from `0` through `2147483647`; `0` retains the local `65536`-byte default. Explicit flags override configuration-file values. Negative, fractional and malformed selected values fail startup.

Native SMTP and POP3 previews are bounded by their UTF-8 encoded byte length after sanitization, preserve empty lines, and reset preview content, truncation and size accounting for each message. A preview never ends inside a UTF-8 character. Keyword matching can use only captured preview content within that limit; keywords never enable body capture implicitly.

Standalone live email analysis retires idle TCP parser state before accepting a continuation, even between periodic cleanup ticks. The default idle timeout is two minutes. Live expiry uses the local observation clock; captured timestamps and raw PCAP bytes remain unchanged. A later continuation cannot complete an expired partial SMTP DATA message, POP3 RETR response or IMAP literal.

Routine email startup diagnostics summarize content filters without logging sender, recipient, subject, mailbox, command or keyword selector text. Deliberately requested protocol stdout/JSON and structured `smtp.log` metadata retain their documented fields.

### RADIUS Authentication and Accounting {#radius-authentication-and-accounting}

<!-- i18n:skip -->

```bash
sudo lc sniff radius -i eth0
```

Captures visible UDP RADIUS authentication and accounting messages, associates
responses with observed requests, and redacts credential-bearing attributes
from routine output. Narrow capture to an exact account or deployment-bound
line identity when required:

<!-- i18n:skip -->

```bash
sudo lc sniff radius -i eth0 --radius-username 'alice@example.test'
```

**Key flags:**

| Flag                           | Default     | Description                                                 |
| ------------------------------ | ----------- | ----------------------------------------------------------- |
| `--radius-port`                | `1812,1813` | Additional RADIUS UDP ports                                 |
| `--radius-username`            | —           | Exact complete User-Name                                    |
| `--radius-mac`                 | —           | Exact uppercase-hyphen Calling-Station-Id                   |
| `--radius-mac-profile`         | —           | Required with MAC: `calling-station-id-uppercase-hyphen-v1` |
| `--radius-attribute`           | —           | Complete hex AVP; repeat for conjunctive matching           |
| `--radius-line-profile`        | —           | Line identity source: `nas-port-id` or `agent-circuit-id`   |
| `--radius-line-id`             | —           | Exact line identity value                                   |
| `--radius-transaction-timeout` | `30s`       | Request/response association lifetime                       |

The [RADIUS capture and POI chapter](../part5-advanced/radius.md) documents all
shared flags, scope binding, state limits, and optional LI delivery.

### VoIP Analysis {#voip-analysis}

VoIP is lippycat's most feature-rich protocol mode:

Start a basic VoIP capture:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0
```

Filter by a SIP user (wildcards are supported):

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 -u alicent
```

Use a suffix match:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 -u "*456789"
```

Filter for multiple users:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 -u "alicent,robb"
```

Restrict capture to a specific SIP port:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 -S 5060
```

Use a custom RTP port range:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 -R 8000-9000
```

**Key flags:**

| Flag                     | Short | Default       | Description                                                                  |
| ------------------------ | ----- | ------------- | ---------------------------------------------------------------------------- |
| `--sip-user`             | `-u`  | —             | SIP user/phone to match (wildcards, comma-separated)                         |
| `--sip-port`             | `-S`  | —             | SIP port(s), comma-separated                                                 |
| `--rtp-port-range`       | `-R`  | `10000-32768` | RTP port range(s)                                                            |
| `--udp-only`             | `-U`  | `false`       | Legacy UDP-only mode; hidden and deprecated                                  |
| `--tcp-performance-mode` | `-M`  | —             | TCP profile: `balanced`, `throughput`, `latency`, `memory`                   |
| `--gpu-backend`          | `-g`  | `auto`        | GPU backend in CUDA builds: `auto`, `cuda`, `opencl`, `cpu-simd`, `disabled` |
| `--pcap-grace-period`    | —     | `5s`          | Grace period before closing per-call PCAPs                                   |
| `--esp-null`             | —     | `false`       | Decapsulate ESP via trailer/SPI validation                                   |
| `--esp-heuristic`        | —     | `false`       | Decapsulate ESP by sniffing payload content                                  |
| `--esp-icv-size`         | —     | `-1` (auto)   | ICV size in bytes: `0`, `8`, `12`, or `16`                                   |

#### ESP-NULL Decapsulation {#esp-null-decapsulation}

ESP decapsulation is off by default: without `--esp-null` or `--esp-heuristic`, ESP packets are passed through untouched and are not admitted by the VoIP BPF filter.

Enable it for VoIP traffic inside ESP-NULL tunnels (common in IPsec deployments where encryption is disabled but ESP framing remains):

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 --esp-null --esp-icv-size 12
```

lippycat strips the ESP header and ICV trailer, exposing the inner UDP/SIP/RTP packets for normal analysis. With `--esp-icv-size -1` (the default), the ICV size is auto-detected.

`--esp-heuristic` identifies ESP-NULL by inspecting payload content instead of the ESP trailer. Prefer `--esp-null` where the SA is known to be NULL-encrypted: on genuinely encrypted SAs the content heuristic can mistake ciphertext for inner traffic.

## PCAP File Output {#pcap-file-output}

### Writing PCAP Files {#writing-pcap-files}

Save captured packets for offline analysis with `-w`:

<!-- i18n:skip -->

```bash
sudo lc sniff -i eth0 -w capture.pcap
```

The resulting file can be opened in Wireshark, analyzed with tshark, or read back with `lc watch file`.

Each protocol subcommand also supports `-w`:

For DNS:

<!-- i18n:skip -->

```bash
sudo lc sniff dns -i eth0 -w dns-traffic.pcap
```

For VoIP:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 -w voip-traffic.pcap
```

### Per-Call PCAP (VoIP) {#per-call-pcap-voip}

In VoIP mode, the `-w` flag automatically creates separate PCAP files per call, split by SIP signaling and RTP media:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 --sip-user alicent -w /var/capture/alicent
```

This creates `/var/capture/alicent_sip_<callid>.pcap` and `/var/capture/alicent_rtp_<callid>.pcap`.

For more advanced per-call PCAP features (directory organization, filename patterns, completion hooks), see [Central Aggregation with `lc process`](../part3-distributed/process.md) and [Standalone Mode with `lc tap`](../part3-distributed/tap.md).

## Performance Tuning {#performance-tuning}

### TCP Performance Modes {#tcp-performance-modes}

TCP reassembly is needed for SIP-over-TCP and HTTP. lippycat offers pre-configured performance profiles via `-M` / `--tcp-performance-mode`:

| Profile      | Memory Budget | Best For                      |
| ------------ | ------------- | ----------------------------- |
| `balanced`   | 100 MB        | Most use cases (default)      |
| `throughput` | 500 MB        | High-traffic environments     |
| `latency`    | 200 MB        | Real-time analysis            |
| `memory`     | 25 MB         | Embedded systems, low traffic |

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 -M throughput
```

For fine-grained control, individual TCP parameters can be tuned (goroutine limits, buffer sizes, timeouts). See `lc sniff voip --help` for the full list.

### Port Narrowing {#port-narrowing}

On TCP-heavy networks, use explicit SIP and RTP port constraints to keep the capture focused while still allowing SIP-over-TCP when it exists:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 -S 5060 -R 10000-20000
```

The older `--udp-only` VoIP flag is still accepted for compatibility but hidden and deprecated because it can miss TCP SIP traffic.

### GPU Acceleration {#gpu-acceleration}

Offload application-filter pattern matching to CUDA for high-throughput capture:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 -g auto
```

The `sniff voip` GPU flags are registered only in CUDA builds, such as binaries built with `make build-cuda`.

| Backend     | Flag Value | Requirements                                 |
| ----------- | ---------- | -------------------------------------------- |
| CUDA        | `cuda`     | NVIDIA GPU + CUDA toolkit, `make build-cuda` |
| CPU SIMD    | `cpu-simd` | AVX2 or SSE4.2 support                       |
| Auto-detect | `auto`     | Selects best available                       |

OpenCL is not currently implemented. The value is accepted for configuration compatibility but falls back to CPU matching. SIP parsing and Call-ID extraction also remain CPU operations.

See [Performance Optimization](../part5-advanced/performance.md) for GPU configuration and benchmarks.

### Virtual Interface Injection {#virtual-interface-injection}

Inject filtered packets into a virtual network interface for consumption by other tools:

<!-- i18n:skip -->

```bash
sudo lc sniff voip -i eth0 -V --vif-name lc0
```

This creates a `lc0` TAP interface that other tools (Wireshark, tcpdump) can capture from, seeing only the filtered traffic lippycat selected.

| Flag                         | Default | Description                                |
| ---------------------------- | ------- | ------------------------------------------ |
| `-V` / `--virtual-interface` | `false` | Enable virtual interface                   |
| `--vif-name`                 | `lc0`   | Interface name                             |
| `--vif-type`                 | `tap`   | Type: `tap` (Layer 2) or `tun` (Layer 3)   |
| `--vif-startup-delay`        | `3s`    | Delay before injection starts              |
| `--vif-replay-timing`        | `false` | Respect original PCAP packet timing        |
| `--vif-buffer-size`          | `65536` | Injection queue size (packets)             |
| `--vif-netns`                | —       | Network namespace for isolation            |
| `--vif-drop-privileges`      | —       | Drop to this user after interface creation |
