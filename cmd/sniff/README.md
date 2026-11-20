# Sniff Command - CLI Packet Capture

The `sniff` command provides CLI-mode packet capture with support for general packet capture and VoIP-specific analysis.

## Commands

### General Packet Capture

```bash
# Live capture with JSON output (default)
lc sniff --interface eth0 --filter "port 80"
lc sniff -i eth0 -f "tcp and port 5060"

# Read from PCAP file
lc sniff --read-file capture.pcap

# Text format output (legacy)
lc sniff -i eth0 --format text
```

**Common Flags:**

- `-i, --interface` - Network interface to capture from
- `-f, --filter` - BPF filter expression
- `-r, --read-file` - Read from PCAP file instead of live capture
- `--replay-loop` - Number of file replay passes (default `1`, `0` repeats until interrupted)
- `--replay-loop-delay` - Delay between file replay passes (default `0s`)
- `--format` - Output format: `json` (default), `text`
- `-q, --quiet` - Quiet mode - don't print packets (only statistics to stderr)
- `--esp-null` - Decapsulate ESP as NULL-encrypted using ESP trailer/SPI validation (off by default)
- `--esp-heuristic` - Decapsulate ESP by sniffing payload content for SIP (off by default)
- `--esp-icv-size` - ESP ICV size in bytes (0, 8, 12, 16; -1 = auto-detect). Requires `--esp-null`

## Repeated File Replay

Replay one or more PCAP files a fixed number of times, or continuously until
Ctrl+C. The options are inherited by every protocol subcommand and require
file input. Files are merged in timestamp order on each pass.

```bash
lc sniff -r capture.pcap --replay-loop 3
lc sniff dns -r first.pcap second.pcap --replay-loop 0 --replay-loop-delay 1s
sudo lc sniff -r capture.pcap --replay-loop 0 \
  --virtual-interface --vif-replay-timing --vif-startup-delay 10s
```

Attach a viewer to `lc0` during the startup delay for a continuous traffic demo.
Original packet timing applies to virtual-interface injection; other file
processing runs as quickly as possible. Startup, pacing, and inter-pass delays
are cancellable. The virtual interface and output sinks stay open across passes,
while protocol analysis and timing reset. Raw PCAP output retains every pass
with original packet bytes and timestamps. Per-call VoIP files also accumulate
all passes; TCP SIP output continues to reconstruct complete-message frames.
Injected traffic receives current kernel timestamps. Continuous replay stops on
errors or a pass with no packets matching the capture filter. There is no delay
after the final pass.

Virtual-interface replay stops with a nonzero exit status if interface setup
fails for lack of permission. Creating the interface requires `CAP_NET_ADMIN`;
run replay with `sudo` or grant the binary the required capability. No packets
are replayed after that error.

```yaml
sniff:
  replay_loop: 0
  replay_loop_delay: 1s
```

## Structured Protocol Logs

`sniff` can write the same normalized logs as `process` and `tap` without
changing its packet output on stdout. The flags are inherited by protocol
subcommands:

```bash
lc sniff dns -r capture.pcap --log-dir ./logs --log-streams conn,dns
sudo lc sniff tls -i eth0 --log-dir /var/log/lippycat --log-format json
```

Logging is disabled until `--log-dir` is set. TSV is the default; JSON means
JSONL records in the same `*.log` stream files. Event and per-stream queues are
bounded, so overload warnings indicate incomplete logs. Stop with `SIGINT` or
`SIGTERM` to drain and close files cleanly.

See [Structured Protocol Logs](../../docs/STRUCTURED_LOGS.md) for every flag and
field, rotation hooks, `partial` connection semantics, SIEM examples, and privacy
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

Inventory is enabled by default within active event analysis. Ordinary `sniff`
without structured logs, an explicit event sink, or requested file extraction
does not create that optional runtime. Protocol decoding, selection, and packet
output remain available. Disable inventory with `--inventory=false` or
`events.inventory.enabled: false` in YAML. Inventory CIDRs filter observed
subjects; they do not reduce packet capture or other analysis work.

## Output Formats

### JSON Format (Default)

JSON Lines format - one JSON object per line, suitable for streaming and parsing:

```bash
# Capture to JSON (default)
lc sniff -r testdata/pcaps/sip.pcap 2>/dev/null | head -1
```

**Output:**

```json
{
  "Timestamp": "2025-09-28T18:59:18.000001+02:00",
  "SrcIP": "192.168.1.100",
  "DstIP": "192.168.1.101",
  "SrcPort": "5060",
  "DstPort": "5060",
  "Protocol": "TCP",
  "Length": 74,
  "Info": "Flags: [SYN]",
  "RawData": null,
  "NodeID": "Local",
  "Interface": "sip.pcap",
  "VoIPData": null,
  "LinkType": 1
}
```

**Parse with jq:**

```bash
lc sniff -r capture.pcap 2>/dev/null | jq -r '"\(.Timestamp) \(.SrcIP):\(.SrcPort) → \(.DstIP):\(.DstPort) \(.Protocol) \(.Info)"'
```

**Output:**

```
2025-09-28T18:59:18.000001+02:00 192.168.1.100:5060 → 192.168.1.101:5060 TCP Flags: [SYN]
```

**Filter with jq:**

```bash
# Only TCP packets
lc sniff -r capture.pcap 2>/dev/null | jq 'select(.Protocol == "TCP")'

# Only packets to port 443
lc sniff -r capture.pcap 2>/dev/null | jq 'select(.DstPort == "443")'

# Extract specific fields
lc sniff -r capture.pcap 2>/dev/null | jq '{time: .Timestamp, src: .SrcIP, dst: .DstIP, proto: .Protocol}'
```

### Text Format

Legacy gopacket text representation:

```bash
lc sniff -r capture.pcap --format text 2>/dev/null | head -1
```

### stdout/stderr Separation

Following Unix conventions:

- **stdout**: Packet data only (JSON or text format)
- **stderr**: Structured logs (JSON format)

```bash
# Redirect logs to file, packets to stdout
lc sniff -i eth0 2>logs.json | process-packets.py

# Suppress logs entirely
lc sniff -i eth0 2>/dev/null | jq .

# Only show statistics (quiet mode suppresses packet output)
lc sniff -r capture.pcap --quiet
```

**Example stderr logs:**

```json
{"time":"2025-10-19T13:18:04.33104697+02:00","level":"INFO","msg":"Starting packet sniffer"}
{"time":"2025-10-19T13:18:04.332556652+02:00","level":"INFO","msg":"Packet processing completed","total_packets":5}
```

## Offline Mode (PCAP Files)

When reading from PCAP files (`--read-file`), the command automatically:

- Exits cleanly when all packets are processed (no need for Ctrl+C)
- Works with pipes and `head` commands
- Processes at maximum speed (no rate limiting)

```bash
# Process entire file and exit
lc sniff -r capture.pcap 2>/dev/null | wc -l

# Process first 100 packets and exit
lc sniff -r capture.pcap 2>/dev/null | head -100

# Extract all SIP packets
lc sniff -r capture.pcap -f "port 5060" 2>/dev/null | jq -c .
```

### DNS Capture

```bash
# Basic DNS capture
lc sniff dns -i eth0

# Filter by domain pattern
lc sniff dns -i eth0 --domain "*.example.com"

# UDP-only (ignore TCP DNS)
lc sniff dns -i eth0 --udp-only

# With tunneling detection
lc sniff dns -i eth0 --detect-tunneling

# Read from PCAP file
lc sniff dns -r capture.pcap

# Write to output file
lc sniff dns -i eth0 -w dns-output.pcap
```

**DNS-Specific Flags:**

- `--domain` - Filter by domain pattern (glob-style, e.g., `*.example.com`)
- `--domains-file` - Load domain patterns from file (one per line, # for comments)
- `--udp-only` - Capture UDP DNS only (ignore TCP DNS)
- `--dns-port` - DNS port(s) to capture, comma-separated (default: `53`)
- `--track-queries` - Enable query/response correlation (default: true)
- `--detect-tunneling` - Enable DNS tunneling detection (default: true)
- `-w, --write-file` - Write captured DNS packets to PCAP file

**Features:**

- Query/response correlation with response time tracking
- DNS tunneling detection via entropy analysis
- Domain pattern filtering (glob-style wildcards)
- Top queried domains statistics

### Email Capture (SMTP/IMAP/POP3)

```bash
# Basic email capture (all protocols)
lc sniff email -i eth0

# SMTP only
lc sniff email -i eth0 --protocol smtp

# IMAP only
lc sniff email -i eth0 --protocol imap

# POP3 only
lc sniff email -i eth0 --protocol pop3

# Filter by sender domain
lc sniff email -i eth0 --sender "*@example.com"

# Filter by recipient
lc sniff email -i eth0 --recipient "admin@*"

# Filter by subject containing keyword
lc sniff email -i eth0 --subject "*invoice*"

# Use keyword file for body matching
lc sniff email -i eth0 --protocol smtp --keywords-file keywords.txt --capture-body

# Read from PCAP file
lc sniff email -r capture.pcap
```

Body preview capture is opt-in and requires `--protocol smtp` or `--protocol pop3`; enabling it with `imap` or `all` is rejected before capture. `email.capture_body` requires a boolean, and `email.max_body_size` accepts integers from `0` through `2147483647`; `0` retains the local `65536`-byte default. Explicit flags override configuration-file values. Negative, fractional and malformed selected values fail startup.

Native SMTP and POP3 previews are bounded by their UTF-8 encoded byte length after sanitization, preserve empty lines, and reset preview content, truncation and size accounting for each message. A preview never ends inside a UTF-8 character. Keyword matching can use only captured preview content within that limit; keywords never enable body capture implicitly.

Standalone `sniff email` shares one reader budget across SMTP, IMAP and POP3 and both TCP directions. Configure `email.reader.max_sessions` (default `1000`), `email.reader.max_bytes` (default `67108864`) and `email.reader.max_session_bytes` (default `8388608`); the exact environment variables `LIPPYCAT_EMAIL_READER_MAX_SESSIONS`, `LIPPYCAT_EMAIL_READER_MAX_BYTES` and `LIPPYCAT_EMAIL_READER_MAX_SESSION_BYTES` override configuration. Values must be positive decimal integers; malformed values fail before capture or output creation. Byte limits account for owned reader/parser backing and descriptors, rather than process RSS. Admission or parser refusal aborts the affected analysis generation without evicting another session. Shutdown debug statistics report retained and peak bytes and separate refusal counts; these are analysis attempts, not packet or event delivery losses.

Standalone mail reassembly separates source, capture epoch, input file, encapsulation and capture-policy generations. Retention uses the observation clock while original capture timestamps remain intact. Replay records without a known observation high-water are refused for analysis and counted in `assembly_context_refusals`; independent raw PCAP output remains available. Native assembler pages retain their separate page limits. The reader budget does not replace those limits or bound legacy tracker APIs and every downstream consumer.

Routine email startup diagnostics summarize content filters without logging sender, recipient, subject, mailbox, command or keyword selector text. Deliberately requested protocol stdout/JSON and structured `smtp.log` metadata retain their documented fields.

**Email-Specific Flags:**

- `--protocol` - Email protocol to capture: `smtp`, `imap`, `pop3`, `all` (default: `all`)
- `--address` - Filter by email address pattern (matches sender OR recipient, glob-style)
- `--sender` - Filter by sender address pattern (MAIL FROM, glob-style)
- `--recipient` - Filter by recipient address pattern (RCPT TO, glob-style)
- `--subject` - Filter by subject pattern (glob-style)
- `--mailbox` - Filter by IMAP mailbox name (glob-style)
- `--command` - Filter by IMAP/POP3 command (glob-style, e.g., `FETCH`, `RETR`)
- `--keywords-file` - Load keywords from file for subject/body matching (Aho-Corasick)
- `--capture-body` - Enable bounded SMTP or POP3 body previews (requires explicit `--protocol`)
- `--max-body-size` - Maximum body size to capture in bytes (default: 64KB)
- `--smtp-port` - SMTP port(s) to capture, comma-separated (default: `25,587,465`)
- `--imap-port` - IMAP port(s) to capture, comma-separated (default: `143,993`)
- `--pop3-port` - POP3 port(s) to capture, comma-separated (default: `110,995`)
- `--track-sessions` - Enable session tracking (default: true)
- `-w, --write-file` - Write captured email packets to PCAP file

**Pattern Files:** Load patterns from files (one per line, # for comments):

- `--addresses-file`, `--senders-file`, `--recipients-file`, `--subjects-file`

**Features:**

- SMTP command/response parsing
- IMAP command/response parsing
- POP3 command/response parsing
- Session tracking and correlation
- MAIL FROM/RCPT TO extraction
- STARTTLS detection
- Message-ID correlation

### HTTP Capture

```bash
# Basic HTTP capture
lc sniff http -i eth0

# Filter by host
lc sniff http -i eth0 --host "*.example.com"

# Filter by path
lc sniff http -i eth0 --path "/api/*"

# Filter by method
lc sniff http -i eth0 --method "POST,PUT,DELETE"

# Filter by status code
lc sniff http -i eth0 --status "4xx,5xx"

# Use keyword file for body matching
lc sniff http -i eth0 --keywords-file keywords.txt --capture-body

# HTTPS decryption with keylog file
lc sniff http -i eth0 --tls-keylog /tmp/sslkeys.log

# Read from PCAP file with decryption
lc sniff http -r capture.pcap --tls-keylog keys.log
```

**HTTP-Specific Flags:**

- `--host` - Filter by host pattern (glob-style, e.g., `*.example.com`)
- `--path` - Filter by path/URL pattern (glob-style, e.g., `/api/*`)
- `--method` - Filter by HTTP methods (comma-separated, e.g., `GET,POST`)
- `--status` - Filter by status codes (e.g., `404`, `4xx`, `400-499`)
- `--user-agent` - Filter by User-Agent pattern (glob-style)
- `--content-type` - Filter by Content-Type pattern (glob-style)
- `--keywords-file` - Load keywords from file for body matching (Aho-Corasick)
- `--capture-body` - Enable HTTP body content capture (for keyword matching)
- `--max-body-size` - Maximum body size to capture in bytes (default: 64KB)
- `--http-port` - HTTP port(s) to capture, comma-separated (default: `80,8080,8000,3000,8888`)
- `--track-requests` - Enable request/response tracking (default: true)
- `--tls-keylog` - Path to SSLKEYLOGFILE for TLS decryption (HTTPS traffic)
- `--tls-keylog-pipe` - Path to named pipe for real-time TLS key injection
- `-w, --write-file` - Write captured HTTP packets to PCAP file

**Pattern Files:** Load patterns from files (one per line, # for comments):

- `--hosts-file`, `--paths-file`, `--user-agents-file`, `--content-types-file`

**Features:**

- HTTP request/response parsing
- Request/response correlation with RTT measurement
- TCP stream reassembly
- Host/path extraction
- Content-type detection
- HTTPS decryption via SSLKEYLOGFILE

### TLS Capture

```bash
# Basic TLS capture
lc sniff tls -i eth0

# Filter by SNI pattern
lc sniff tls -i eth0 --sni "*.example.com"

# Filter by JA3 fingerprint
lc sniff tls -i eth0 --ja3 "e35d9e5ba41e1b6e51ba3ee8..."

# Multiple TLS ports
lc sniff tls -i eth0 --tls-port 443,8443

# Read from PCAP file
lc sniff tls -r capture.pcap

# Write matching packets to file
lc sniff tls -i eth0 -w tls-output.pcap
```

**TLS-Specific Flags:**

- `--sni` - Filter by SNI pattern (glob-style, e.g., `*.example.com`)
- `--sni-file` - Load SNI patterns from file (one per line)
- `--ja3` - Filter by JA3 fingerprint hash (32-char hex)
- `--ja3-file` - Load JA3 hashes from file (one per line)
- `--ja3s` - Filter by JA3S fingerprint hash (32-char hex)
- `--ja3s-file` - Load JA3S hashes from file (one per line)
- `--ja4` - Filter by JA4 fingerprint (e.g., `t13d1516h2_...`)
- `--ja4-file` - Load JA4 fingerprints from file (one per line)
- `--tls-port` - TLS port(s) to capture, comma-separated (default: `443`)
- `--track-connections` - Enable ClientHello/ServerHello correlation (default: true)
- `-w, --write-file` - Write captured TLS packets to PCAP file

**Features:**

- JA3/JA3S/JA4 fingerprint calculation
- SNI (Server Name Indication) extraction
- ClientHello/ServerHello correlation
- TLS version and cipher suite analysis
- Fingerprint-based filtering

### VoIP Capture (SIP/RTP)

```bash
lc sniff voip --interface eth0 --sip-user alicent
lc sniff voip -i eth0 -u alicent,robb --write-file
lc sniff voip --read-file voip-capture.pcap --sip-user alicent
```

The `sniff voip` subcommand provides SIP/RTP-specific capture with advanced filtering, TCP reassembly, and optional GPU acceleration.

## VoIP Mode Features

### SIP User Filtering

**Purpose:** Capture traffic for specific SIP users by filtering on SIP headers (From, To, P-Asserted-Identity).

```bash
# Single user
lc sniff voip -i eth0 --sip-user alicent@example.com

# Multiple users (comma-separated)
lc sniff voip -i eth0 --sip-user alicent,robb,charlie

# User without domain
lc sniff voip -i eth0 --sip-user alicent
```

#### Wildcard Pattern Matching

Wildcard patterns allow flexible matching for international phone number formats and username variations:

| Pattern   | Type     | Description                              |
| --------- | -------- | ---------------------------------------- |
| `alice`   | Contains | Substring match (backward compatible)    |
| `*456789` | Suffix   | Matches any prefix + `456789`            |
| `alice*`  | Prefix   | Matches `alice` + any suffix             |
| `*alice*` | Contains | Explicit contains (same as no wildcards) |
| `\*alice` | Literal  | Escaped `*` treated as literal character |

**Examples:**

```bash
# Match phone numbers ending in 456789 (handles E.164, 00-prefix, tech prefixes)
# Matches: +49123456789, 0049123456789, *31#+49123456789
lc sniff voip -i eth0 --sip-user '*456789'

# Match usernames starting with "alice"
# Matches: alice, alicent, alice-backup
lc sniff voip -i eth0 --sip-user 'alice*'

# Combine multiple patterns
lc sniff voip -i eth0 --sip-user '*456789,*999000,admin*'

# Match literal asterisk (tech prefix)
lc sniff voip -i eth0 --sip-user '\*31#'
```

**Note:** Quote patterns containing `*` to prevent shell expansion.

### BPF Filter Optimization

**Purpose:** Optimize BPF filters for high-traffic networks where TCP overhead overwhelms SIP handling.

**Flags:**

- `--udp-only` - Capture UDP only, bypass TCP SIP (reduces CPU on TCP-heavy networks)
- `--sip-port` - Restrict SIP capture to specific port(s), comma-separated
- `--rtp-port-range` - Custom RTP port range(s), comma-separated (default: 10000-32768)

**Examples:**

```bash
# UDP-only VoIP capture (bypass TCP reassembly)
lc sniff voip -i eth0 --udp-only

# Restrict SIP to port 5060
lc sniff voip -i eth0 --sip-port 5060

# Multiple SIP ports
lc sniff voip -i eth0 --sip-port 5060,5061,5080

# Custom RTP port range
lc sniff voip -i eth0 --rtp-port-range 8000-9000

# Multiple RTP ranges
lc sniff voip -i eth0 --rtp-port-range 8000-9000,40000-50000

# Combined: UDP-only with specific SIP port
lc sniff voip -i eth0 --udp-only --sip-port 5060

# With host filter
lc sniff voip -i eth0 --filter "host 10.0.0.1" --sip-port 5060
```

**Generated BPF Filters:**

| Input                                      | Generated BPF Filter                                               |
| ------------------------------------------ | ------------------------------------------------------------------ |
| `--udp-only`                               | `udp`                                                              |
| `--sip-port 5060`                          | `(port 5060) or (udp portrange 10000-32768)`                       |
| `--sip-port 5060 --udp-only`               | `udp and ((port 5060) or (portrange 10000-32768))`                 |
| `--rtp-port-range 8000-9000`               | `(udp portrange 8000-9000)`                                        |
| `--filter "host 10.0.0.1" --sip-port 5060` | `(host 10.0.0.1) and ((port 5060) or (udp portrange 10000-32768))` |

**When to use:**

- Networks with high non-VoIP TCP traffic (web servers, databases)
- UDP-only SIP environments (most SIP deployments)
- Custom SIP port configurations
- Non-standard RTP port ranges

### PCAP File Writing

**Flag:** `--write-file` / `-w`

Enables writing captured VoIP packets to PCAP files for later analysis.

```bash
lc sniff voip -i eth0 -u alicent --write-file
```

### GPU Acceleration

**Purpose:** Accelerate application-filter matching against SIP users, URIs, and other values after the protocol parser has extracted them. SIP parsing and Call-ID extraction remain CPU operations.

These flags are available on `sniff voip` only in CUDA builds. Non-CUDA builds do not register them.

**Flags:**

- `--gpu-enable` - Enable GPU acceleration (default: true)
- `--gpu-backend` - Backend selection: `auto`, `cuda`, `opencl`, `cpu-simd`, `disabled`
- `--gpu-batch-size` - Batch size for GPU processing (default: 1024)
- `--gpu-max-memory` - Maximum GPU memory in bytes (0 = auto)

**Examples:**

```bash
# Auto-detect best available backend
lc sniff voip -i eth0 --gpu-backend auto

# Force CUDA backend
lc sniff voip -i eth0 --gpu-backend cuda --gpu-batch-size 2048

# Use CPU SIMD only (no GPU)
lc sniff voip -i eth0 --gpu-backend cpu-simd

# Disable acceleration entirely
lc sniff voip -i eth0 --gpu-enable=false
```

**Backend Selection:**

- `auto` - Automatically selects CUDA when available, then CPU SIMD
- `cuda` - NVIDIA GPU acceleration (requires CUDA)
- `opencl` - Reserved compatibility value; the backend is not implemented and falls back to CPU
- `cpu-simd` - CPU SIMD instructions (AVX2/SSE4.2)
- `disabled` - No acceleration (pure Go implementation)

### Pattern Matching Algorithm

**Purpose:** Select the algorithm for matching SIP usernames and phone numbers against filter patterns.

**Flags:**

- `--pattern-algorithm` - Pattern matching algorithm: `auto`, `linear`, `aho-corasick` (default: auto)
- `--pattern-buffer-mb` - Memory budget for pattern buffer in MB (default: 64)

**Algorithm Selection:**

| Algorithm      | Complexity | Best For      | Description                                              |
| -------------- | ---------- | ------------- | -------------------------------------------------------- |
| `auto`         | Adaptive   | General use   | Selects Aho-Corasick for ≥100 patterns, linear otherwise |
| `linear`       | O(n×m)     | <100 patterns | Simple linear scan, low memory overhead                  |
| `aho-corasick` | O(n+m+z)   | ≥100 patterns | Trie-based automaton, ~265x faster at 10K patterns       |

**Examples:**

```bash
# Auto-select algorithm (recommended)
lc sniff voip -i eth0 --pattern-algorithm auto

# Force Aho-Corasick for large pattern sets
lc sniff voip -i eth0 --pattern-algorithm aho-corasick

# Force linear scan for small pattern sets with minimal memory
lc sniff voip -i eth0 --pattern-algorithm linear --pattern-buffer-mb 16
```

### TCP Performance Tuning

VoIP mode includes extensive TCP reassembly configuration for handling SIP over TCP.

#### Performance Profiles (Recommended)

**Flag:** `--tcp-performance-mode`

Use predefined performance profiles that auto-configure 17+ TCP parameters:

```bash
# Balanced (default) - Good for most use cases
lc sniff voip -i eth0 --tcp-performance-mode balanced

# Minimal - Low memory usage (embedded/constrained environments)
lc sniff voip -i eth0 --tcp-performance-mode minimal

# High Performance - Maximum throughput (high-traffic environments)
lc sniff voip -i eth0 --tcp-performance-mode high_performance

# Low Latency - Minimize processing delay (real-time analysis)
lc sniff voip -i eth0 --tcp-performance-mode low_latency
```

**Profile Characteristics:**

| Profile            | Memory | Throughput | Latency | Use Case                      |
| ------------------ | ------ | ---------- | ------- | ----------------------------- |
| `minimal`          | 25MB   | Low        | Medium  | Embedded systems, low traffic |
| `balanced`         | 100MB  | Medium     | Medium  | General purpose (default)     |
| `high_performance` | 500MB  | High       | Higher  | High-traffic production       |
| `low_latency`      | 200MB  | Medium     | Low     | Real-time analysis            |

See [docs/PERFORMANCE.md](../../docs/PERFORMANCE.md) for detailed profile specifications.

#### Fine-Grained TCP Configuration

For advanced users, individual TCP parameters can be overridden:

**Advisory Threshold:**

- `--tcp-max-goroutines` - Advisory threshold for TCP stream processing goroutine warnings (0 = use default); it does not reject streams

**Resource Limits:**

- `--max-tcp-buffers` - Maximum number of TCP packet buffers (0 = use profile default)
- `--tcp-assembler-max-pages` - Maximum pages for TCP assembler (0 = use profile default)

**Timing Parameters:**

- `--tcp-cleanup-interval` - Resource cleanup interval (0 = use profile default)
- `--tcp-buffer-max-age` - Maximum age for TCP packet buffers (0 = use profile default)
- `--tcp-stream-max-queue-time` - Maximum time a stream can wait in queue (0 = use profile default)
- `--tcp-stream-timeout` - Timeout for TCP stream processing (0 = use profile default)

**Strategy Options:**

- `--tcp-buffer-strategy` - Buffering strategy: `adaptive`, `fixed`, `ring` (default: adaptive)
- `--enable-backpressure` - Enable backpressure handling for TCP streams
- `--memory-optimization` - Enable memory usage optimizations

**Examples:**

```bash
# Override specific parameters while using balanced profile
lc sniff voip -i eth0 \
  --tcp-performance-mode balanced \
  --max-tcp-buffers 10000 \
  --enable-backpressure

# Full manual configuration (not recommended - use profiles instead)
# The goroutine value below changes only the warning threshold.
lc sniff voip -i eth0 \
  --tcp-max-goroutines 8 \
  --max-tcp-buffers 5000 \
  --tcp-buffer-strategy adaptive \
  --tcp-stream-timeout 300s \
  --enable-backpressure \
  --memory-optimization
```

## Configuration File Support

All flags can be specified in the configuration file (`~/.config/lippycat/config.yaml`):

```yaml
voip:
  # BPF filter optimization
  udp_only: false
  sip_ports: "5060,5061"
  rtp_port_ranges: "10000-32768"

  # GPU acceleration
  gpu_enable: true
  gpu_backend: "auto"
  gpu_batch_size: 1024
  gpu_max_memory: 0

  # Pattern matching algorithm
  pattern_algorithm: "auto" # auto, linear, or aho-corasick
  pattern_buffer_mb: 64 # Memory budget for pattern buffer in MB

  # TCP performance
  tcp_performance_mode: "balanced"
  enable_backpressure: true
  memory_optimization: false

  # Fine-grained TCP config (optional)
  max_goroutines: 0 # Use the default advisory warning threshold
  max_tcp_buffers: 5000
  tcp_cleanup_interval: 60s
  tcp_buffer_max_age: 300s
  tcp_stream_max_queue_time: 120s
  tcp_stream_timeout: 300s
  tcp_assembler_max_pages: 100
  tcp_buffer_strategy: "adaptive"
```

## Virtual Interface Integration

**Status:** Production-ready (v0.2.10+, Linux only)

Expose filtered packet streams to third-party tools (Wireshark, tcpdump, Snort) via virtual TAP/TUN interface.

### Quick Start

```bash
# PCAP replay with filtering (tcpreplay alternative)
sudo lc sniff voip -r capture.pcap --sip-user alice --virtual-interface

# Monitor in another terminal
wireshark -i lc0
```

### Use Cases

#### 1. PCAP Replay Filtering

```bash
# Replay large PCAP, filter for specific user
sudo lc sniff voip -r 10GB-capture.pcap --sip-user alice --virtual-interface

# Capture filtered stream
tcpdump -i lc0 -w alice-calls.pcap
```

#### 2. Live VoIP Monitoring

```bash
# Capture only VoIP traffic
sudo lc sniff voip -i eth0 --virtual-interface

# Multiple tools can monitor simultaneously
wireshark -i lc0 &
snort -i lc0 -c voip-rules.conf &
```

#### 3. Timing Replay

```bash
# Preserve PCAP timing (like tcpreplay)
sudo lc sniff voip -r capture.pcap --virtual-interface --vif-replay-timing

# Verify timing with tcpdump
tcpdump -i lc0 -tttt -n
```

### Configuration

```bash
--virtual-interface              # Enable virtual interface
--vif-name lc0                   # Interface name (default: lc0)
--vif-type tap                   # Interface type: tap or tun (default: tap)
--vif-buffer-size 65536          # Injection queue size (default: 65536)
--vif-startup-delay 3s           # Delay before injection starts
--vif-replay-timing              # Respect PCAP timestamps
```

### Permissions

Requires `CAP_NET_ADMIN` capability:

```bash
# Recommended: File capabilities
sudo setcap cap_net_admin+ep /usr/local/bin/lc
lc sniff voip -i eth0 --virtual-interface

# Alternative: Run as root
sudo lc sniff voip -i eth0 --virtual-interface
```

**See:** [docs/VIRTUAL_INTERFACE.md](../../docs/VIRTUAL_INTERFACE.md) for complete guide and tool integration examples.

## Best Practices

1. **Start with profiles** - Use `--tcp-performance-mode` instead of manual tuning
2. **Monitor memory usage** - Use system tools (`top`, `ps`) to verify profile fits your environment
3. **Use GPU filtering where appropriate** - CUDA builds can accelerate matching large application-filter sets; parsing remains on the CPU
4. **Enable backpressure** - Prevents memory exhaustion under heavy load
5. **Test with sample traffic** - Validate configuration with representative PCAP files first

## See Also

- [docs/PERFORMANCE.md](../../docs/PERFORMANCE.md) - Detailed performance tuning guide
- [docs/VIRTUAL_INTERFACE.md](../../docs/VIRTUAL_INTERFACE.md) - Virtual interface guide and tool integration
- [cmd/show/README.md](../show/README.md) - Show commands for diagnostics
- [docs/SECURITY.md](../../docs/SECURITY.md) - Security features and configuration

## RADIUS capture

`lc sniff radius` observes visible UDP authentication and accounting on 1812/1813
and additional `--radius-port` ports. Shared `--radius-username`, `--radius-mac`,
`--radius-attribute`, and scoped `--radius-line-profile` / `--radius-line-id`
predicates use exact, conjunctive matching. Ordinary capture needs no LI build
or task. The shared `radius.*` YAML keys and `LIPPYCAT_RADIUS_*` environment
variables configure the same profiles and bounded transaction state.

See the [RADIUS operator guide](../../docs/RADIUS.md) for flag defaults, supported
messages, MAC and line mapping rules, mirrored BRAS/BNG deployment, counters and
local tap and direct mutual-TLS hunt/process POI setup. Synthetic distributed
release verification has passed with upgraded peers; external operator and MDF
acceptance remain pending. Relays preserve ordinary outputs but cannot authorize X2.

### ECH offer counts

`lc sniff tls` reports `ECH offered / ClientHello` from the shared bounded TCP
analysis runtime, including segmented handshakes and excluding TCP retransmissions.
The unit is a completely framed ClientHello, not a unique connection. Counts cover
captured traffic before display-content filters. Unknown/partial ClientHellos and
older peer metadata do not contribute a false negative. Extension 65037 includes
GREASE offers; presence does not prove server acceptance or reveal the inner
ClientHello. See the [TLS manual](../../docs/manual/src/part5-advanced/tls.md#ech-offer-visibility)
for packet/event metadata, structured-log fields, and TUI retention scope.

### Structured DNS notices

`--dns-notices` enables canonical DNS tunneling findings independently of command
hooks; DNS mode retains its default-enabled `--detect-tunneling` option. Select
`--log-dir ./logs --log-streams notice --log-format json` for optional JSONL output
(the default stream set is unchanged). Offline analysis uses capture timestamps
for detector debounce and expiry. Sniff does not own an external-command worker.
See the [DNS notice guide](../../docs/manual/src/part5-advanced/dns.md#structured-dns-security-notices)
for observation counting, resource bounds, scope and evidence fields.
