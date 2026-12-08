# Performance Tuning Guide

This document provides comprehensive guidance for optimizing lippycat's performance across different deployment scenarios and traffic patterns.

## Table of Contents

- [TCP Performance Profiles](#tcp-performance-profiles)
- [GPU Acceleration](#gpu-acceleration)
- [Pattern Matching Algorithm](#pattern-matching-algorithm)
- [VoIP Filter Regression Benchmark](#voip-filter-regression-benchmark)
- [Network Capture Optimization](#network-capture-optimization)
- [Distributed Mode Performance](#distributed-mode-performance)
- [Memory Management](#memory-management)
- [Monitoring and Diagnostics](#monitoring-and-diagnostics)
- [Environment-Specific Tuning](#environment-specific-tuning)

## TCP Performance Profiles

TCP performance profiles provide pre-configured settings for different use cases. Profiles automatically configure 17-19 parameters for optimal performance.

### Available Profiles

#### 1. Minimal Profile

**Use Case:** Embedded systems, low-traffic environments, resource-constrained deployments

**Characteristics:**

- Memory: 25MB
- Max Buffers: 500
- Throughput: Low
- Latency: Medium

**Configuration:**

```bash
lc sniff voip --tcp-performance-mode minimal
```

**Detailed Settings:**

```yaml
voip:
  tcp_performance_mode: "minimal"
  # Auto-configured parameters:
  # - tcp_batch_size: 8
  # - max_tcp_buffers: 500
  # - tcp_buffer_strategy: fixed
  # - tcp_memory_limit: 25MB
  # - stream_queue_buffer: 50
  # - tcp_stream_max_queue_time: 60s
  # - tcp_buffer_max_age: 120s
  # - tcp_cleanup_interval: 30s
  # - memory_optimization: true
  # - enable_backpressure: true
  # - tcp_stream_timeout: 180s
  # - tcp_assembler_max_pages: 25
  # - tcp_io_threads: 1
```

**When to Use:**

- Raspberry Pi or embedded devices
- Test/development environments
- Low call volume (<10 concurrent calls)
- Memory <512MB available

#### 2. Balanced Profile (Default)

**Use Case:** General-purpose deployments, production environments with moderate traffic

**Characteristics:**

- Memory: 100MB
- Max Buffers: 5,000
- Throughput: Medium
- Latency: Medium

**Configuration:**

```bash
lc sniff voip --tcp-performance-mode balanced
# Or omit flag (balanced is default)
lc sniff voip
```

**Detailed Settings:**

```yaml
voip:
  tcp_performance_mode: "balanced"
  # Auto-configured parameters:
  # - tcp_batch_size: 32
  # - max_tcp_buffers: 5000
  # - tcp_buffer_strategy: adaptive
  # - tcp_memory_limit: 100MB
  # - stream_queue_buffer: 250
  # - tcp_stream_max_queue_time: 120s
  # - tcp_buffer_max_age: 300s
  # - tcp_cleanup_interval: 60s
  # - memory_optimization: false
  # - enable_auto_tuning: true
  # - enable_backpressure: true
  # - tcp_stream_timeout: 300s
  # - tcp_assembler_max_pages: 100
  # - tcp_io_threads: NumCPU
```

**When to Use:**

- Standard production deployments
- 10-100 concurrent calls
- Memory 2-8GB available
- Balanced CPU/memory trade-off needed

#### 3. High Performance Profile

**Use Case:** High-traffic environments, data center deployments, maximum throughput

**Characteristics:**

- Memory: 500MB
- Max Buffers: 20,000
- Throughput: High
- Latency: Higher (due to batching)

**Configuration:**

```bash
lc sniff voip --tcp-performance-mode high_performance
```

**Detailed Settings:**

```yaml
voip:
  tcp_performance_mode: "high_performance"
  # Auto-configured parameters:
  # - tcp_batch_size: 64
  # - max_tcp_buffers: 20000
  # - tcp_buffer_strategy: ring
  # - tcp_memory_limit: 500MB
  # - stream_queue_buffer: 1000
  # - tcp_stream_max_queue_time: 180s
  # - tcp_buffer_max_age: 600s
  # - tcp_cleanup_interval: 120s
  # - memory_optimization: false
  # - enable_auto_tuning: true
  # - enable_backpressure: false
  # - tcp_stream_timeout: 600s
  # - tcp_assembler_max_pages: 500
  # - tcp_io_threads: NumCPU * 2
  # - tcp_compression_level: 0  # No compression
```

**When to Use:**

- High call volume (100-1000+ concurrent calls)
- Memory >8GB available
- Data center environments
- Maximum throughput priority

#### 4. Low Latency Profile

**Use Case:** Real-time analysis, immediate processing requirements, minimal delay

**Characteristics:**

- Memory: 200MB
- Max Buffers: 2,000
- Throughput: Medium
- Latency: Low

**Configuration:**

```bash
lc sniff voip --tcp-performance-mode low_latency
```

**Detailed Settings:**

```yaml
voip:
  tcp_performance_mode: "low_latency"
  # Auto-configured parameters:
  # - tcp_batch_size: 1
  # - max_tcp_buffers: 2000
  # - tcp_buffer_strategy: fixed
  # - tcp_memory_limit: 200MB
  # - stream_queue_buffer: 100
  # - tcp_stream_max_queue_time: 30s
  # - tcp_buffer_max_age: 60s
  # - tcp_cleanup_interval: 15s
  # - memory_optimization: false
  # - enable_auto_tuning: false
  # - enable_backpressure: false
  # - tcp_stream_timeout: 120s
  # - tcp_assembler_max_pages: 50
  # - tcp_io_threads: NumCPU
  # - tcp_latency_optimization: true
```

**When to Use:**

- Real-time call analysis
- Fraud detection systems
- Call quality monitoring
- Sub-second processing requirements

### Profile Comparison

| Metric          | Minimal  | Balanced   | High Perf    | Low Latency |
| --------------- | -------- | ---------- | ------------ | ----------- |
| Memory          | 25MB     | 100MB      | 500MB        | 200MB       |
| Max Buffers     | 500      | 5,000      | 20,000       | 2,000       |
| Batch Size      | 8        | 32         | 64           | 1           |
| IO Threads      | 1        | NumCPU     | NumCPU*2     | NumCPU      |
| Buffer Strategy | Fixed    | Adaptive   | Ring         | Fixed       |
| Backpressure    | Yes      | Yes        | No           | No          |
| Auto-Tuning     | No       | Yes        | Yes          | No          |
| Best For        | Embedded | Production | High Traffic | Real-Time   |

### Overriding Profile Settings

You can override specific profile parameters:

```bash
# Use balanced profile but increase buffers
lc sniff voip \
  --tcp-performance-mode balanced \
  --max-tcp-buffers 10000

# Use high_performance but enable backpressure
lc sniff voip \
  --tcp-performance-mode high_performance \
  --enable-backpressure

# Use minimal but increase timeout
lc sniff voip \
  --tcp-performance-mode minimal \
  --tcp-stream-timeout 300s
```

## GPU Acceleration

GPU acceleration is used by capture-side application filters to match already extracted values, such as SIP users and URIs, against large filter sets. SIP parsing and Call-ID extraction run on the CPU.

### Backend Selection

lippycat supports CUDA acceleration with automatic CPU SIMD fallback:

**Priority Order:** CUDA > CPU SIMD > Pure Go

The `opencl` backend name is accepted for configuration compatibility, but the OpenCL implementation is currently a stub and is not selected by auto-detection. If requested explicitly, initialization fails and matching falls back to the CPU path.

#### Auto Detection (Recommended)

```bash
lc sniff voip --gpu-backend auto
```

Automatically selects the best available backend.

#### CUDA Backend

**Requirements:**

- NVIDIA GPU (Compute Capability 6.0+)
- CUDA Toolkit 11.0+
- nvidia-driver 470+

**Configuration:**

```bash
lc sniff voip --gpu-backend cuda --gpu-batch-size 2048
```

**Best For:**

- NVIDIA GPU available
- Very high packet rates (>100K pps)
- Maximum throughput needed

#### CPU SIMD Backend

**Requirements:** None (always available)

**Configuration:**

```bash
lc sniff voip --gpu-backend cpu-simd
```

**Best For:**

- No GPU available
- Moderate performance improvement needed
- Default fallback

### GPU Tuning Parameters

**Batch Size:**

```bash
# Small batches (low latency)
--gpu-batch-size 256

# Medium batches (balanced)
--gpu-batch-size 1024

# Large batches (high throughput)
--gpu-batch-size 4096
```

**Memory Limits:**

```bash
# Auto-detect available GPU memory
--gpu-max-memory 0

# Limit to 2GB
--gpu-max-memory 2147483648
```

These flags are registered for `sniff voip` only in CUDA builds. A regular non-CUDA `sniff` binary does not expose them. Hunter and tap application filtering can still use the built-in CPU matching path without CUDA.

## Pattern Matching Algorithm

lippycat uses configurable pattern matching algorithms for filtering SIP usernames and phone numbers against filter patterns.

### Algorithm Selection

**Flag:** `--pattern-algorithm`

| Algorithm      | Complexity | Memory   | Best For              |
| -------------- | ---------- | -------- | --------------------- |
| `auto`         | Adaptive   | Variable | General use (default) |
| `linear`       | O(n×m)     | Low      | <100 patterns         |
| `aho-corasick` | O(n+m+z)   | Higher   | ≥100 patterns         |

Where:

- n = input length (username)
- m = total pattern length
- z = number of matches

**Auto Mode Behavior:**

- Uses Aho-Corasick for ≥100 patterns
- Falls back to linear scan for fewer patterns
- Provides optimal balance of speed and memory

### Configuration

```bash
# Auto-select (recommended for most cases)
lc sniff voip -i eth0 --pattern-algorithm auto

# Force Aho-Corasick for LI-scale workloads
lc sniff voip -i eth0 --pattern-algorithm aho-corasick

# Linear scan for small pattern sets
lc sniff voip -i eth0 --pattern-algorithm linear

# Increase pattern buffer for large pattern sets
lc sniff voip -i eth0 --pattern-algorithm aho-corasick --pattern-buffer-mb 128
```

**Config File:**

```yaml
voip:
  pattern_algorithm: "auto"
  pattern_buffer_mb: 64
```

### Benchmark Results

Performance comparison at various pattern counts:

| Pattern Count | Linear Scan | Aho-Corasick | Speedup |
| ------------- | ----------- | ------------ | ------- |
| 10            | 1.2 µs      | 0.8 µs       | 1.5x    |
| 100           | 12 µs       | 0.9 µs       | 13x     |
| 1,000         | 120 µs      | 1.0 µs       | 120x    |
| 10,000        | 1.2 ms      | 1.1 µs       | ~1,100x |
| 100,000       | 12 ms       | 1.3 µs       | ~9,200x |

**Key Observations:**

- Aho-Corasick has ~constant match time regardless of pattern count
- Linear scan time scales linearly with pattern count
- At 10K patterns, AC is ~265x faster than linear scan
- Build time is higher for AC but amortized across all matches

### LI-Scale Workloads

For lawful intercept scale deployments (10K-100K patterns):

```bash
# Recommended settings
lc hunt voip --processor processor:55555 \
  --pattern-algorithm aho-corasick \
  --pattern-buffer-mb 128 \
  --gpu-backend auto
```

**Memory Usage:**

- ~1 byte per pattern character for automaton
- 100K patterns (avg 20 chars) ≈ 2MB automaton
- Dense state tables add ~1MB per 1K states
- Total: <100MB for 100K patterns

## VoIP Filter Regression Benchmark

The v0.11.3 validation includes a generated, media-heavy VoIP workload to guard
against classified RTP being treated as possible SIP. These measurements are
regression evidence, not a throughput commitment: capture hardware, enabled
sinks, filter distribution, and traffic shape determine production capacity.

The application-filter microbenchmark was measured before and after the fix on
the same generic CPU-only environment (Linux/amd64, Go 1.26.3, benchmark
concurrency 32, 13th-generation Intel Core i9 class CPU):

| Revision | Identity filters |       ns/op |  B/op | allocs/op |
| -------- | ---------------: | ----------: | ----: | --------: |
| Before   |              400 | 4,449–4,879 | 2,259 |        52 |
| After    |              500 | 1,536–1,616 | 1,475 |        18 |

The post-fix run deliberately uses the Phase 4 minimum of 500 identity filters,
so this is a conservative comparison rather than an identical-input
microbenchmark. It shows that classified media no longer pays the former SIP
identity-parsing cost even with a larger configured filter set.

The LocalSource benchmark uses a 100-packet generated cycle: three SDP INVITEs,
92 classified RTP packets, and five SIP OPTIONS requests. The RTP cases include
selected inherited-only traffic, unselected traffic, and direct IP-filter-only
traffic. Five repeated one-second runs produced:

|       ns/op |       packets/s |  B/op | allocs/op | LocalSource full calls/op | packet-level calls/op | processor matcher calls/op | processor identity work/op |
| ----------: | --------------: | ----: | --------: | ------------------------: | --------------------: | -------------------------: | -------------------------: |
| 3,546–3,927 | 254,678–281,971 | 1,885 |        28 |                         0 |                  0.92 |                       0.08 |                       0.08 |

The benchmark exercises packet classification, VoIP call association, direct
and inherited selection, local packet conversion and normalization, batching,
and cleanup callbacks. It excludes capture-device and kernel I/O, live BPF
installation, downstream processor and subscriber sinks, PCAP/log writing,
gRPC transport, and TUI rendering. Its timing must therefore not be read as
whole-node packet capacity.

Run the checks with:

```bash
go test -tags all ./internal/pkg/hunter \
  -run '^TestApplicationFilterClassifiedRTPPacketLevelAllocationCeiling$'
go test -tags all ./internal/pkg/processor/source -run '^$' \
  -bench '^BenchmarkLocalSourceMixedVoIP$' -benchmem
```

The structural allocation check requires zero allocations in the classified
RTP packet-level filter operation. The LocalSource benchmark also asserts the
matching boundary directly: classified media accounts for exactly 0.92
packet-level calls per packet and zero LocalSource full-match calls. Associated
RTP is recognized before SIP filtering, so only the eight SIP control packets
per cycle enter the processor matcher or perform identity work. Matcher entry
and identity work are counted separately to prevent a benchmark-side protocol
gate from concealing calls made by the composed tap path.

A bounded two-second run of this generated workload produced CPU and allocation
profiles. Inspection of their complete node lists found no
`hunter.extractSIPHeaders` or hunter identity-matching frames. SIP parser frames
remain expected because eight percent of the workload is intentional SIP
control traffic. Generate equivalent temporary profiles without writing capture
data into the repository:

```bash
go test -tags all ./internal/pkg/processor/source -run '^$' \
  -bench '^BenchmarkLocalSourceMixedVoIP$' -benchtime=2s -count=1 \
  -cpuprofile=/tmp/lippycat-voip-cpu.prof \
  -memprofile=/tmp/lippycat-voip-mem.prof
```

## Network Capture Optimization

### Interface Configuration

**Promiscuous Mode:**

```bash
# Enable for shared network segments
lc hunt --processor processor:55555 --promisc

# Disable for switched networks (default)
lc hunt --processor processor:55555
```

**Buffer Sizes:**

```bash
# Default (10,000 packets)
--buffer-size 10000
--sip-buffer-size 0  # SIP priority capacity automatically matches buffer-size

# High traffic (increase buffer)
--buffer-size 50000

# Low traffic (reduce memory)
--buffer-size 5000
```

The capture path has regular, SIP-priority, and merged-output lanes. A positive
`--sip-buffer-size` overrides automatic sizing when memory and SIP burst
headroom need to be tuned independently. SIP demotions mean priority service
degraded but the packet was retained; they are excluded from packet-drop
totals. Use all three lane length/capacity gauges together. Larger buffers
absorb bounded bursts but cannot compensate indefinitely when arrival exceeds
downstream service capacity.

### Live Capture Backends and Receive Buffers

Live hunter and tap sources with an effective BPF restriction use a dedicated
receive-disabled Linux `AF_PACKET` socket on named Ethernet and loopback
interfaces. The source installs the complete predicate before enabling reception.
Unsupported interface and predicate combinations fail before activation.
Select named interfaces when upgrading a restricted source configured with
the libpcap `any` pseudo-interface.
Unrestricted sources normally use the libpcap live handle. After successful
startup, check the `backend` field of the `Capture source snaplen` log for the
activated source. It is `af_packet` for the dedicated socket, `libpcap` for
classic live capture, and `offline` for file capture. Restrictions can change
with managed filters, so check this field again after a capture replacement.

For tap and hunter, the requested kernel receive-buffer size comes from
`--pcap-buffer-size`, then `LIPPYCAT_PCAP_BUFFER_SIZE`, then the root YAML
`pcap_buffer_size` key. Values are bytes. Omitting the setting or supplying a
nonpositive value selects 16 MiB. `--buffer-size` and `--sip-buffer-size`
configure separate userspace capacities in packets.

On Linux, use `ss -0 -a -n -e -m -p` in the capture process's network namespace
with permission to see its packet sockets. Match the process and bound
interface. A mapped libpcap packet ring appears in `/proc/<pid>/maps` as a
mapping of the capture socket inode from `ss` or `/proc/<pid>/fd`. The mapped
range gives its byte size. If libpcap does not expose a ring, record the
effective ring size as unavailable. For the dedicated socket, the `rb` value
in `skmem` reflects Linux `SO_RCVBUF` accounting. Linux may clamp the request
to `net.core.rmem_max` and reports the resulting size doubled for bookkeeping.
Compare requests and observed values using the same backend and accounting
method.

#### Comparing live backends with generated traffic

Run the opt-in observation in a fresh Linux network namespace with permission
to create packet sockets and configure its interfaces.

```bash
LIPPYCAT_TEST_CAPTURE_BACKENDS=1 go test -tags all -exec 'unshare -Urn' \
  ./internal/pkg/capture -run '^TestLiveCaptureBackendObservations$' -count=1 -v
```

The test uses loopback and a disposable Ethernet pair. Each backend receives
the same number of generated UDP packets with the same burst schedule and
matching BPF condition. The reader fills a bounded userspace queue whose
output is held during the observation. Each row gives the offered packet rate,
requested buffer, effective socket accounting or ring size when available,
and separate kernel, interface, and userspace drop deltas. Interpret the
results as observations of that host and workload.

One Linux 6.18 and libpcap 1.11 run sent 4,096 packets per row with a 4 MiB
receive-buffer request and 64 slots in each userspace lane.

| Interface | Backend | Effective receive buffer | Offered packets/s | Backend receive delta | Kernel drop delta | Interface drop delta | Userspace drop delta |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| Loopback | libpcap | 4 MiB ring | 98,976 | 8,192 | 0 | 0 | 3,967 |
| Loopback | Dedicated `AF_PACKET` | 8 MiB `SO_RCVBUF` | 106,640 | 4,096 | 0 | 0 | 3,967 |
| Virtual Ethernet | libpcap | 4 MiB ring | 116,727 | 4,096 | 0 | 0 | 3,967 |
| Virtual Ethernet | Dedicated `AF_PACKET` | 8 MiB `SO_RCVBUF` | 111,797 | 4,096 | 0 | 0 | 3,967 |

The libpcap loopback receive sample counted two records per generated packet.
Userspace refusals were identical in this run because the same bounded input
and output lanes filled while their consumer was held.

### BPF Filters

Use BPF filters to reduce capture scope and improve performance:

```bash
# SIP only (UDP + TCP)
--filter "port 5060"

# SIP + RTP range
--filter "port 5060 or portrange 10000-20000"

# Specific hosts
--filter "host 192.168.1.100 and port 5060"

# Complex filter
--filter "port 5060 or (udp and portrange 10000-20000)"
```

**Performance Impact:** BPF filters are applied in kernel space and significantly reduce overhead.

## Distributed Mode Performance

### Hunter Configuration

**Batch Parameters:**

```bash
# Low latency
lc hunt --processor processor:55555 \
  --batch-size 16 \
  --batch-timeout 50

# Balanced
lc hunt --processor processor:55555 \
  --batch-size 64 \
  --batch-timeout 100

# High throughput
lc hunt --processor processor:55555 \
  --batch-size 256 \
  --batch-timeout 500
```

**VoIP Filtering at Edge:**

Enable VoIP filtering at hunters to reduce bandwidth:

```bash
lc hunt voip --processor processor:55555 \
  --enable-voip-filter \
  --gpu-backend auto
```

**Bandwidth Reduction:** 90%+ when using targeted filters.

### Processor Configuration

**Connection Limits:**

```bash
# Default (100 hunters, 100 subscribers)
lc process --max-hunters 100 --max-subscribers 100

# High scale (500 hunters)
lc process --max-hunters 500 --max-subscribers 200

# Unlimited subscribers
lc process --max-subscribers 0
```

**Resource Usage:**

- Per hunter: ~5-10MB RAM
- Per subscriber: ~2-5MB RAM

### Hierarchical Mode

Use hierarchical processors for gradual aggregation:

```
Edge (50 hunters) → Regional (10 edge procs) → Central (5 regional procs)
```

**Benefits:**

- Reduced central load
- Geographic distribution
- Gradual filtering and aggregation

See [docs/DISTRIBUTED_MODE.md](DISTRIBUTED_MODE.md#hierarchical-mode) for complete setup.

## Memory Management

### Memory Profiling

**Enable pprof on loopback:**

```bash
# Start a node with the debug listener enabled
lc tap voip -i eth0 --debug-listen 127.0.0.1:6060

# Capture heap profile
go tool pprof http://localhost:6060/debug/pprof/heap
```

`--debug-listen` is available on `tap`, `process`, and `hunt`. Non-loopback
binds are refused unless `--debug-allow-non-loopback` is set. Existing
deployments may still use `LC_PPROF_ADDR=127.0.0.1:6060` as a compatibility
fallback when the flag is omitted.

### Memory Optimization Flags

```bash
# Enable memory optimization
lc sniff voip --memory-optimization

# Reduce TCP buffers
lc sniff voip --max-tcp-buffers 2000

# Use minimal profile
lc sniff voip --tcp-performance-mode minimal
```

### Post-burst RSS on Linux with transparent huge pages

On hosts where `/sys/kernel/mm/transparent_hugepage/enabled` shows `always`,
transparent huge pages (THP) can contribute to RSS staying high after a TCP
connection burst even when Go has released heap memory. As an operational
trial, start the process with `GODEBUG=disablethp=1` and compare post-burst RSS
with Go runtime heap metrics (including heap in-use and released bytes) under
the same workload. This setting disables huge pages for Go heap memory; it does
not release live objects or impose a process memory cap. The observed RSS gap
has not been apportioned to THP. See the [Go GC guidance on Linux THP](https://go.dev/doc/gc-guide#Linux_transparent_huge_pages)
and [Go's GODEBUG documentation](https://go.dev/doc/godebug). Go describes
`disablethp` as a workaround that may be removed in a future release.

## Detector Capacity and Retention

The stateful protocol detector bounds both active flow state and cached
detection results. The defaults are 100,000 entries for each structure:

```yaml
detector:
  max_flows: 100000
  max_cache_entries: 100000
  max_sip_ip_pairs: 100000
```

Reaching either cap is **capacity pressure**, not a packet-drop counter. On a
new key at the cap, the detector removes an oldest 10% batch (at least one
entry) to create hysteresis before admitting the new key. Flow state is ordered
by last activity; cached results are ordered by expiration. Previously seen
traffic whose state was evicted may therefore need to be classified again, and
stateful detection can lose history for that flow.

Lowering `detector.max_flows` bounds memory more tightly and makes each pressure
batch smaller, which can improve worst-case detector pauses on constrained
hosts. The cost is shorter retention under high flow cardinality: more flows
are reclassified and long-lived but quiet flows may lose protocol history.
Raising the cap retains more history and reduces pressure frequency, but uses
more memory and makes each 10% eviction event larger. Tune
`detector.max_cache_entries` with the same principle. All three detector limits
must be positive decimal integers; zero, negative, null, fractional, malformed
and overflowing values stop bounded command startup before capture or output.

The documented environment variables `LIPPYCAT_DETECTOR_MAX_FLOWS`, `LIPPYCAT_DETECTOR_MAX_CACHE_ENTRIES` and `LIPPYCAT_DETECTOR_MAX_SIP_IP_PAIRS` take precedence over YAML. Missing settings retain the established defaults. Limits are immutable for a detector lifetime; changing an initialized shared detector's limits is rejected rather than silently using earlier values.

Indexed file analysis owns a separate fixed profile with 100,000 entries for each structure. The runtime settings above do not reconfigure that profile. File startup validates the settings without creating an unused shared detector; the owned analysis detector shuts down when indexing ends.

Detector diagnostics appear separately in the remote TUI statistics for each hunter and local tap. Entries and capacities are gauges; removals and pressure episodes are cumulative counts; last eviction size and duration are single-episode snapshots. A SIP pressure episode is one full insertion requiring capacity reclamation, distinct from the number of pairs removed or expired. Older sources may omit SIP pressure episodes; this is unavailable, while an explicit zero is measured zero. An uninitialized detector is unavailable, and diagnostic polling never initializes it. These values do not contribute to packet loss or node-health calculations.

Change one cap at a time under a representative flow mix. Confirm that resident
memory plateaus, packet loss does not increase, and pressure episodes do not
repeat continuously. A continuously rising eviction count indicates working-set
cardinality above the configured cap; it does not by itself prove overload.

### Detector Performance Acceptance

Release qualification runs the sustained-at-cap detector benchmarks at 1,000,
10,000, and 100,000 entries for both flow tracking and detection caching, plus
the concurrent-worker benchmark. Accept a change only when ordinary insertions
between eviction events no longer grow linearly with the configured cap and the
100,000-entry eviction batch remains below **100 ms** on every supported
production hardware class. The 100 ms limit is the packet-buffer latency budget
derived from the default hunter/tap batch timeout.

Record average throughput together with tail insertion and eviction-batch
latency; throughput alone can hide a capture-visible pause. Absolute timings are
release evidence for the tested host, kernel, Go toolchain, build tags, worker
count, and traffic fixture. They are not hardware-independent CI thresholds;
automated regression checks should enforce cardinality scaling and allocation
behavior instead.

### Identifying Memory Leaks

```bash
# Monitor memory over time
watch -n 10 'ps aux | grep lc'

# Monitor process stats
top -p $(pgrep -f 'lc (sniff|hunt|process|tap)')
```

## Monitoring and Diagnostics

### Capture and Hunter Heartbeats

The local JSON log message `Capture heartbeat` at info level reports
cumulative counters about every 30 seconds.
Each active capture handle reports its interface's counters, alongside the
latest session-wide samples and userspace buffer totals. The hunter gRPC
heartbeat sends a separate set of source statistics to the processor.

| Counter | Unit and scope |
| --- | --- |
| JSON `pcap_kernel_dropped` | Packet records the backend reports as dropped at the kernel receive stage for this handle. |
| JSON `pcap_interface_dropped` | Interface packet drops reported through this handle when the backend supplies them. The dedicated Linux socket exports no separate interface-drop statistic. A zero value can mean unavailable. |
| JSON `total_kernel_dropped` | Sum of the latest kernel and interface drop samples across the capture session. The underlying observations can overlap. |
| JSON `packet_buffer_dropped` | Packet products refused by the shared regular and SIP userspace input lanes over the buffer's lifetime. SIP demotion retains a packet and has its own counter. |
| gRPC `stats.packets_dropped` | Source collector's local refusal and discard total. It includes the capture input lanes, post-capture drops and selected-product retirement discards. Kernel and interface counters are outside this total. |

For per-interface counters, subtract the prior sample for the same handle
from the later sample. For session-wide counters, retain one sample per time
interval for the shared scope and calculate its delta. Summing
`total_kernel_dropped` or `packet_buffer_dropped` across interface rows would
count the shared totals again. Session totals include the most recent sample
from each interface, so their component sample times may differ. Divide a
delta by the actual elapsed seconds for a rate. Start a new baseline after a
handle, session or buffer replacement as appropriate, or when a counter
decreases. For gRPC counters, use
the same source and `counter_epoch`; the collector accumulates the lane
refusals across buffer replacements and samples each buffer's final joined
tail. Treat a missing epoch as unknown and a saturated count as a lower bound.

`pcap_packets_received` keeps the backend's original record scope. The JSON
`packets_processed` field counts logical outputs that reached packet-buffer
admission, including refused products. Reassembly can change that population.
Use stage-specific counters for processor queues, analysis and TUI loss.

### Detector Capacity Telemetry

Detector telemetry is nested under each `HunterStats.detector` heartbeat; tap
reports the same fields for its local capture source:

| Fields                                                              | Semantics                                            |
| ------------------------------------------------------------------- | ---------------------------------------------------- |
| `flow_entries`, `cache_entries`                                     | Current gauges                                       |
| `flow_evictions`, `cache_evictions`                                 | Cumulative entries removed to make capacity headroom |
| `flow_expired_removals`, `cache_expired_removals`                   | Cumulative TTL removals                              |
| `flow_pressure_episodes`, `cache_pressure_episodes`                 | Cumulative eviction-batch events                     |
| `flow_last_eviction_duration_ns`, `cache_last_eviction_duration_ns` | Most recent batch duration snapshots                 |
| `flow_last_eviction_batch_size`, `cache_last_eviction_batch_size`   | Most recent batch-size snapshots                     |

Counters are monotonic for the lifetime of that detector and reset when a new
detector/capture process starts. Heartbeats are snapshots: never sum cumulative
counters across successive reports. Derive rates from non-negative deltas per
source, treating a lower value as a reset. For fleet totals, sum current gauges
from the latest heartbeat per source and sum per-source counter deltas over the
same interval; source connection or removal changes membership and must not be
misread as detector activity. Keep flow and cache components separate.

For an eviction event, the last batch size and last duration describe only the
most recently completed event. Do not sum these fields across time or derive a
rate from them. Retain samples externally when a mean, maximum, or tail-latency
alert is required.

Trend `flow_last_eviction_duration_ns` rather than waiting for the 100 ms
production ceiling. At the default 100,000-flow cap, batching greatly reduces
total lock work and improves throughput, but an individual eviction episode may
hold the exclusive lock for 27-44 ms versus roughly 7 ms before batching. If
that pause is unacceptable for the workload, lower `detector.max_flows`; do not
revert to per-insertion full-map eviction. Correlate the duration with capture
buffer occupancy and packet-drop telemetry before attributing packet loss to
the detector.

### Real-Time Monitoring

```bash
# Processor health monitoring (requires connection to processor)
watch -n 5 'lc show status -P localhost:55555 --insecure'

# Hunter status
watch -n 5 'lc list hunters -P localhost:55555 --insecure'
```

### Configuration Verification

```bash
# Show local TCP SIP configuration
lc show config

# Show processor topology
lc show topology -P processor:55555 --tls-ca ca.crt
```

### Integration with Monitoring Systems

**Prometheus/Grafana:**

```bash
# Export processor status periodically
*/5 * * * * lc show status -P localhost:55555 --insecure > /var/metrics/lippycat-status.json
```

See [cmd/show/README.md](../cmd/show/README.md) for complete show command reference.

## Environment-Specific Tuning

### Embedded Systems (Raspberry Pi)

```bash
lc sniff voip \
  --tcp-performance-mode minimal \
  --gpu-backend disabled \
  --buffer-size 5000 \
  --memory-optimization
```

**Expected Performance:** 10-50 concurrent calls

### Virtual Machines

```bash
lc sniff voip \
  --tcp-performance-mode balanced \
  --gpu-backend cpu-simd \
  --buffer-size 10000
```

**Considerations:**

- CPU SIMD works well in VMs
- Avoid GPU passthrough complexity
- Adjust buffers based on allocated RAM

### Bare Metal Servers

```bash
lc sniff voip \
  --tcp-performance-mode high_performance \
  --gpu-backend auto \
  --buffer-size 50000 \
  --max-tcp-buffers 20000
```

**Expected Performance:** 100-1000+ concurrent calls

### Kubernetes/Containers

```bash
# Set resource limits
resources:
  limits:
    memory: "4Gi"
    cpu: "4"
  requests:
    memory: "2Gi"
    cpu: "2"

# Tune accordingly
lc sniff voip \
  --tcp-performance-mode balanced \
  --max-tcp-buffers 5000
```

**Considerations:**

- Match profile to memory limits
- Use CPU SIMD (no GPU in containers)
- Monitor with debug commands

## Troubleshooting Performance Issues

### High CPU Usage

**Symptoms:**

- CPU >80% consistently
- System becoming unresponsive

**Solutions:**

```bash
# Reduce batch processing
--tcp-batch-size 16

# Enable backpressure
--enable-backpressure

# Switch to lower performance mode
--tcp-performance-mode balanced
```

### High Memory Usage

**Symptoms:**

- Memory continuously increasing
- OOM killer triggered

**Solutions:**

```bash
# Use minimal profile
--tcp-performance-mode minimal

# Reduce buffers
--max-tcp-buffers 2000

# Enable memory optimization
--memory-optimization
```

### Packet Drops

**Symptoms:**

- Rising named capture-buffer refusals or sustained occupied-slot pressure
- Missing calls in capture

**Solutions:**

```bash
# Increase buffers
--max-tcp-buffers 10000
--buffer-size 20000

# Disable backpressure
--enable-backpressure=false

# Use high performance mode
--tcp-performance-mode high_performance
```

### High Latency

**Symptoms:**

- Slow call processing
- Delayed SIP message extraction

**Solutions:**

```bash
# Use low latency profile
--tcp-performance-mode low_latency

# Reduce batch size
--tcp-batch-size 1

# Reduce timeouts
--tcp-stream-max-queue-time 30s
```

## Best Practices

1. **Start with profiles** - Use predefined profiles before manual tuning
2. **Monitor continuously** - Use `lc show` commands during testing
3. **Test with real traffic** - Validate with representative PCAP files
4. **Use BPF filters** - Reduce capture scope to what's needed
5. **Enable GPU acceleration** - Significant performance improvement
6. **Distribute when possible** - Use hunter/processor for scale
7. **Match resources to traffic** - Choose profile based on expected load
8. **Monitor processor status** - Watch for capacity warnings
9. **Baseline performance** - Establish baseline before production
10. **Document configuration** - Save working configs for reproducibility

## See Also

- [cmd/sniff/CLAUDE.md](../cmd/sniff/CLAUDE.md) - Sniff command reference
- [cmd/show/README.md](../cmd/show/README.md) - Show commands for diagnostics
- [docs/tcp-troubleshooting.md](tcp-troubleshooting.md) - TCP troubleshooting
- [docs/GPU_ACCELERATION.md](GPU_ACCELERATION.md) - GPU acceleration guide
- [docs/DISTRIBUTED_MODE.md](DISTRIBUTED_MODE.md) - Distributed mode guide

### SIP endpoint association retention

`detector.max_sip_ip_pairs` limits pairs retained for SIP TCP teardown detection
(default 100,000; positive values are required). The limit is snapshotted when
creating the SIP signature. At capacity, a new pair evicts the pair with the
oldest SIP observation; teardown lookups do not refresh retention. Capacity
pressure can therefore reduce teardown correlation for older pairs.

Pairs expire 30 minutes after their last SIP observation. The detector removes
up to 1,024 expired pairs each second, including during idle traffic, and waits
for cleanup to stop at shutdown. A backlog may delay physical removal, but
lookups always enforce the TTL. Cleanup stops at the first live pair and never
scans the whole map.

When a detector has been initialized, capture heartbeat logs expose `sip_ip_pair_entries`, `sip_ip_pair_max_entries`,
`sip_ip_pair_ttl_evictions`, `sip_ip_pair_cap_evictions`, and
`sip_ip_pair_pressure_episodes`. The same fields
appear in gRPC `HunterStats.detector`, including tap's virtual hunter, and in
`stats.detector` in `lc show hunter` and `lc list hunters` JSON output.

A nonzero `sip_ip_pair_cap_evictions` means the configured cap has evicted live
associations and teardown classification has lost that history. Monitor its
increase between snapshots to detect ongoing capacity pressure; consider raising
`detector.max_sip_ip_pairs` with sufficient memory headroom. TTL evictions are
normal retention cleanup. Entry and maximum counts are gauges; eviction counts
are cumulative for the SIP signature lifetime and reset on process restart.
Heartbeat telemetry never initializes detection; these fields are omitted when
no detector exists. Capture heartbeats repeat process-wide counts per interface, so do not sum them
across interfaces or successive heartbeats.

### IPv4 fragment retention and outcomes

Live hunt, tap, sniff, and watch capture share IPv4 reassembly across interfaces
within a capture domain. Incomplete datagrams are bounded by the common `ipv4_defrag`
configuration. Defaults are 4,096 active datagrams, 16,384 retained fragments,
16 MiB of retained payload, 128 fragments per datagram, 30 seconds stale age,
and a 5 second maintenance sweep. Admission at any limit rejects the incoming
fragment without evicting admitted datagrams. A fragment larger than the payload
budget or beyond the per-datagram limit is rejected. All capture domains in one live activation or all files in one ordered pass
share the IPv4 datagram, fragment and payload limits. Each scope keeps
separate datagram identities, and each datagram has its own fragment cap.
YAML and environment settings require positive decimal integer counts and positive
Go duration strings. Explicit zero, negative, null, fractional, boolean, collection,
empty or overflowing values are rejected before activation. Canonical environment
overrides take precedence over YAML; omitted keys retain the established defaults.
Typed embedding configurations retain zero-for-default behavior. These defaults
bound payload retention, not the Go runtime's total memory use.

Hunt, tap, process, sniff and watch validate the same YAML keys and environment overrides:

```yaml
ipv4_defrag:
  max_datagrams: 4096
  max_fragments: 16384
  max_payload_bytes: 16777216
  max_fragments_per_datagram: 128
  stale_age: 30s
  sweep_interval: 5s
```

For example, `LIPPYCAT_IPV4_DEFRAG_MAX_DATAGRAMS=2048` overrides the first
limit. Offline ordered PCAP scanning uses a nondecreasing capture-time high-water
mark for expiry rather than wall time. Every valid input record advances it,
including records excluded by BPF. The shared libpcap loop advances it for each
visible offline record. Expiry occurs exactly at the idle deadline before lookup,
even between sweeps; backward timestamps cannot restore expired fragments. Exact
duplicates do not refresh idle age. Each offline reader also checks its own IPv4
state together with the shared IPv6 state against fixed thresholds of 4,096 flows
and 16 MiB. Raising the configured IPv4 limits leaves these thresholds in place.

Identical duplicate intervals and terminal status consume no additional retention.
Partial overlaps are accepted only when every overlapping byte agrees. Conflicting
bytes, contradictory final bounds and malformed fragments with a valid datagram
key invalidate that datagram, releasing its retained state. Non-final payloads
must be positive multiples of eight; final payloads of one through seven bytes
remain valid. Rebuilt IPv4 views use the owned zero-offset header, including its
options and padding, while capture timestamp and link framing describe the
completing frame. This does not establish provenance for every contributing frame.

The compatibility `ip_fragments` and `reassembled` fields in each interface's
capture heartbeat still mix IPv4 and IPv6, including fragments observed while
reassembly is disabled. Do not divide them to estimate completeness. New
`ipv4_fragments_observed_interface` and
`ipv4_fragments_attempted_interface` fields (and IPv6 equivalents) are ingress
counts for that interface. The separate `IPv4 defragmenter heartbeat` is one
shared session snapshot: observed fragment attempts, completed datagrams,
rejected fragments, expired datagrams, and current retained
state. Its counters are cumulative and reset when capture starts; in-flight
values are gauges. The local TUI statistics view shows the shared IPv4
outcomes. These counters are not repeated per interface in distributed status.
The capacity-eviction field remains for compatibility but this admission policy
does not increment it. Rejection counts incoming fragment attempts; expiry counts
removed incomplete datagrams. Duplicate attempts remain observed fragments but
do not add retained slots or bytes.

A completed datagram is known to have reassembled at the sensor. An expired or
invalidated datagram was incomplete there; counters alone cannot identify whether
an upstream fragment was lost. For incomplete SIP/SDP, check kernel and buffer
drops alongside IPv4 expiry and rejection, then inspect packet timestamps and
fragment IDs in the original capture. A first-fragment flood that drives
capacity rejection is retention pressure, even when the kernel reports no drops.

The following historical measurements predate the overlap, ownership and expiry
checks described above; they do not measure the current reassembler. On an
i9-13900HX, a synthetic two-fragment benchmark measured 1,021–1,039
ns/op and 4,560 B/op before the bounded implementation, versus 1,102–1,212
ns/op and 4,656 B/op after it (200 ms runs, two samples each). The bounded
version retained no more than its configured caps in the synthetic
first-fragment flood test. Its mostly unfragmented path measured 24–25 ns/op
and 0 B/op, versus 23 ns/op and 0 B/op before the change. These short
microbenchmarks informed the earlier default selection; production throughput depends on
traffic mix and packet sizes.

For the parallel two-fragment workload, a temporary benchmark-only timer
around the locked insertion path measured about 202 ns per lock hold at one
worker and 210 ns at eight workers; throughput was about 811 and 933 ns per
datagram, respectively. The timer itself adds overhead and was removed after
measurement. This bounded synthetic workload did not justify sharding the
shared defragmenter; remeasure under production-like packet sizes before
changing that design.

## Opt-in selective VoIP media capture

For `hunt voip` and `tap voip`, `--rtp-ebpf` moves selected endpoint candidate
admission before libpcap packet delivery. It targets unnecessary delivery and
decoding of unrelated RTP/RTCP. It keeps libpcap/cgo; no per-call capture restart
or classic-filter replacement is involved. See
[VoIP eBPF admission](VOIP_EBPF_ADMISSION.md) for configuration and limitations.

Measure broad capture, shadow and enforcement with equivalent traffic and filter
policy. Record match fraction, media legs/lifetimes, compatibility passes, kernel
and userspace drops, queue pressure, map occupancy/errors, allocation and CPU
costs, and SDP-to-publication timing. Separate expected pre-match loss and the
publication interval from unexpected post-publication rejection. Shadow changes
load and cannot stand in for enforcement measurements. The 100 calls/s example is
workload context; there is no new performance acceptance gate.

## IPv6 Fragment Reassembly

IPv6 reassembly uses one retention pool per capture activation or ordered input pass. Capture domains and file arguments have separate correlation maps; adding a scope does not multiply the budget. Defaults are 4,096 retained datagram slots, 16,384 fragment copies, 16 MiB retained payload and 8,192 fragments per datagram, with a 30-second idle deadline. Retained zero-offset extension headers count toward payload bytes. These bounds cover retention, not total process memory.

Exact duplicate ranges add no retention and do not refresh expiry. Every other overlap is rejected, including byte-identical partial overlap. Conflicts or malformed fragments invalidate the retained datagram, release its payload and keep a bounded conflict barrier until its prior deadline. Rejected traffic cannot renew the barrier. Datagram slots include barriers. Incoming work at quota is rejected without evicting another scope.

When reconstruction is enabled, atomic IPv6 fragments are processed independently. A matching identification value cannot make an atomic fragment complete or invalidate queued fragments or barriers; retention pressure does not suppress atomic processing. Capture with reconstruction disabled preserves original frames, including atomic fragments. The zero-offset fragment supplies the IPv6 header, extension prefix and protocol choice; capture time and link framing describe the completing frame. File readers advance shared capture-time expiry before BPF. Live maintenance does not use wall time to expire offline queues, and backward timestamps cannot restore expired state.

Closing a scope releases its reservations and fences late state or clock updates without closing siblings. The common `ipv6_defrag` YAML section accepts `max_datagrams`, `max_fragments`, `max_payload_bytes`, `max_fragments_per_datagram` and `stale_age`. Environment names use `LIPPYCAT_IPV6_DEFRAG_` followed by the uppercase key, for example `LIPPYCAT_IPV6_DEFRAG_MAX_PAYLOAD_BYTES`. Environment values precede YAML; omitted keys retain defaults. Counts must be positive decimal integers and the idle age a positive Go duration string. Explicit zero, negative, null, malformed or overflowing values fail before activation. No dedicated flags or eviction policy are added. Applications embedding capture can override typed limits with `IPv6DefragConfig`, `CaptureOptions.IPv6Defrag` and `WithIPv6DefragConfig`; typed zero values retain their default meaning. Local pool snapshots and `IPv6 defragmenter heartbeat` distinguish attempts, completed datagrams, atomic packets, rejected fragments, expired entries and retained state. Retained datagram slots and expiry counts include conflict barriers.

For both IP families, rejection snapshots report one primary reason per counted rejected fragment attempt: `malformed`, `overlap_conflict`, `header_conflict`, `terminal_conflict`, `invalidated`, `datagram_limit`, `fragment_limit`, `payload_limit` or `datagram_fragment_limit`. The first failing check in the existing validation and admission order supplies the reason. IPv6 overlap rejection includes identical partial overlaps; IPv4 accepts partial overlaps whose shared bytes agree. Duplicates, completion, idle expiry and explicit scope cleanup remain separate outcomes. Rejection totals and reason counters saturate at `18446744073709551615`; a sticky `saturated` flag marks lower bounds. Retained gauges keep their existing meaning.

The shared capture loop includes `ipv4_rejection_reasons` and `ipv6_rejection_reasons` in its session heartbeats. Local Statistics shows both IP families, retained gauges and nonzero reasons. Each IP family reports one snapshot of its shared retention pool, including outcomes from retired scopes. Offline readers publish one final `Offline fragment diagnostics` log for each physical pass with fragment reassembly work, including failure or cancellation. Final counters include retired file readers; retained gauges are zero after cleanup, which does not count as expiry. Prepared index replay does not count fragment work again. Watch-file Statistics preserves this final global input summary across analysis revisions, independently of the current query. These diagnostics are separate from raw packet loss. Incoming fragments are rejected at capacity; configurable eviction remains unsupported.

Remote hunter and tap status carries version 1 fragment snapshots through management heartbeats and processor status/topology. An absent snapshot, unknown version/mode or empty capture epoch means unavailable; a qualified snapshot can report measured zero. The capture epoch belongs to the physical activation/pass and is independent of source counter epochs and connection replacement. Snapshots replace previous values; do not sum polls, topology copies, families or epochs. Mode `live` shows last-sampled owner state, including the final sample before retirement; it is not a freshness or readiness guarantee. Mode `offline_final` contains cumulative pass outcomes with retired zero gauges. Remote Statistics and Nodes show each hunter separately. Rejection saturation qualifies only rejected-attempt totals and reasons. Packet-batch status does not carry this breakdown, and the counters do not change flow control or raw packet loss.

## SIP Scheduling Promotion

The capture buffer promotes TCP flows after a complete SIP start line in one packet. It retains scheduling metadata, never concatenated TCP prefixes. The default shared promotion limit is 4,096 flows with a 120-second idle timeout. Capacity evicts the least recently active promotion with insertion order breaking ties. Unrecognized flows consume no promotion state. Expiry is inclusive and precedes classification; payload continuations refresh activity, while ACK-only traffic does not. Opening SYN resets an old tuple, SYN-ACK preserves it, and FIN/RST removes state after classification.

Hunter and tap accept `--sip-priority-promotion-max-flows` and `--sip-priority-promotion-idle-timeout`. Optional `--sip-priority-partial-prefix-hints` and `--sip-priority-port-hints` default to false. Partial hints inspect a single TCP packet. Port hints inspect nonempty TCP/UDP payloads using `--sip-priority-cleartext-ports` (default `5060`, explicit empty list disables matches). These settings control scheduling, never application parsing or output authority. Both commands validate selected configuration before capture; see their command documentation for YAML and environment names.

One buffer shares its promotion budget across scoped keys. Explicit observation domains, capture epochs, file identities and encapsulation isolate keys; physical mirror interfaces in one supplied domain remain grouped. File classification uses capture time and live classification uses the live clock. Telemetry observes without advancing replay time. Priority fallback, loss counters and same-scope TCP predecessor ordering remain unchanged.

## General TCP Analysis Admission

The shared event-analysis runtime rejects a new TCP connection when `MaxReassemblyStreams` is full, preserving admitted streams instead of flushing the whole assembler. The setting inherits the resolved connection-count limit when omitted (100,000 by default). Admission is tied to actual stream creation: reverse traffic shares a slot, orphan teardown controls do not reserve one, and tuple replacement retires the old generation before counting its successor. Completion, idle expiry, EOF and runtime reset release slots normally.

`Stats.ReassemblyRejected` counts refused admission attempts, including repeated candidates for the same connection. Tap adds it to aggregate analysis-loss status; it is not a raw capture/forwarding loss or a unique-connection count. The compatibility `ReassemblyEvicted` field remains available but quota pressure no longer increments it. This connection quota does not replace separate application payload, contributor/metadata or out-of-order page limits. SIP buffered-stream admission also refuses creation when its configured cap is full or its factory has closed, retaining no native discard entry. Later packets can retry when capacity returns; repeated refusals can add multiple stream-drop diagnostics for one tuple. Its shared bidirectional/sharded slot counter and existing `voip.max_streams` / `--tcp-max-streams` settings (zero = unlimited) remain unchanged.

General event analysis charges HTTP control, pending headers and EOF projections to `events.reassembly.max_retained_bytes` before allocating their conservative connection workspace. Both directions share one claim, retained through synchronous completion callbacks. SSH parser workspace also consumes this shared allowance alongside its existing protocol limits. Sources compete for the same budget; refusal preserves already admitted connections. Retirement, integrity failure and runtime reset release the claims. Dedicated HTTP analysis keeps its existing reservation without charging it twice. These logical reservations do not measure heap usage or RSS.

## TCP Integrity Boundaries

Capture assemblers compare incoming TCP payload with queued and `KeepFrom`-retained bytes before modifying or delivering them. Identical overlaps remain nonduplicating. A differing overlap rejects the entire incoming segment, releases retained pages in both directions and fences that connection generation. Later payload cannot revive it or refresh its failed-state age; teardown, idle expiry, EOF or a distinct opening SYN eventually retires it. Payload sequence positions consistently account for SYN and wrap from `0xffffffff` to zero.

This comparison covers native queued/`KeepFrom` bytes, general per-direction framing and copied TLS payloads, pending close-delimited HTTP headers and TLS record headers, SSH partial framing and banners needed for pending terminal events, and live/offline SIP framing. Sequence ranges follow original wire bytes through parser copies, buffer compaction, read-ahead, normalized SIP lines, replay and recoverable gaps. Semantic admission or discard releases the corresponding ranges; completed observations do not create retransmission history.

The CLI HTTP reader pipeline separates TCP directions and retains original queued, copied and parser-held bytes until an explicit consumption or handler checkpoint. Header and body-preview evidence remains comparable while discarded body tails are released. Its configured worker cap counts each directional parser; reverse-direction refusal leaves the admitted half healthy. The typed factory setting `MaxHeaderBytes` bounds start lines, headers and trailers together (default 1 MiB), independently of streamed body length. Shutdown closes and joins reader pumps, copy workers and parser workers; replay drains normal EOF before cancellation.

SMTP/IMAP/POP3 and multiprotocol email factories now use the same directional ownership, serialized worker admission and joined shutdown. Their typed `MaxPendingBytes` setting defaults to 1 MiB per pending parser frame or transaction. SMTP retains raw MAIL/RCPT and client DATA evidence until completion or reset, including content omitted from previews; oversized pending transactions abort. IMAP validates literal sizes and consumes exactly that many original bytes, preserving binary content, CRLF and following responses. POP3 pairs commands and responses in native capture order despite worker scheduling, distinguishes single-line LIST/UIDL replies, and retains command/content evidence through multiline completion. SASL continuations remain part of AUTH rather than becoming additional commands. Command queues and capture-order markers are bounded separately within the configured parser envelope; these local bounds do not replace producer-wide accounting.

General SMTP analysis retains original MAIL/RCPT and pending DATA command, header, framing and body evidence inside the existing shared 1 MiB connection envelope. An oversized pending transaction now aborts interpretation rather than accumulating unverifiable streamed counters. MAIL replacement, RSET, QUIT and local DATA completion release transaction metadata and evidence. Aggregate payload/contributor/metadata accounting remains incomplete. A successful comparison does not verify released history or every retransmission. Original captured packets remain separate from derived semantic interpretation.

Detected conflicts clear incomplete protocol state before normal completion can emit a result. General framing separates both TCP directions while sharing the existing connection framing and TLS handshake byte limits, including their pending HTTP/TLS headers. General HTTP/TLS/SMTP/DNS framing stops after a known unrecoverable gap, and SSH preserves its directional terminal-gap behavior. Live and offline SIP keep their existing bounded gap resynchronization, but a conflicting overlap permanently fences both directions of that generation. Handler handoffs admitted before the fence may finish; later handoffs and rearm are blocked. A blocked admitted handler can keep bounded read-ahead alive until its worker returns; clearing comparison entries does not free those allocations or release worker ownership early. Generic pipe readers also abort on queue loss, and reader closure releases an idle or blocked pump. HTTP requires complete supported header/body framing even with body previews disabled; an integrity error cannot act as ordinary EOF for a close-delimited response.

Local assembler snapshots expose `ConflictingOverlapEvents` and `ConflictingOverlapBytes` (differing bytes reported by the first detecting owner, not the full rejected segment or a sum across duplicate native/application copies). General analysis exposes `ReassemblyAborts`; SIP exposes `ConflictingOverlapAborts`, and offline SIP exposes `IntegrityFaults()`. These count integrity boundaries, not unique raw packets lost. Tap includes general semantic aborts in aggregate analysis-loss status. Payload/contributor accounting and complete remote integrity telemetry remain separate work.

Hunter SMTP packet retention belongs to one capture processor, with exact observation-scope and capture-policy namespaces in the native TCP key. Missing interface/file facts are filled individually from the original capture record; an explicit observation domain groups physical mirrors while preserving file, producer, epoch and encapsulation identity. Each native generation has a private buffer owner, so a delayed callback cannot drain a replacement. Default limits are 1,000 sessions, 100,000 retained packets and 64 MiB of captured bytes in total; each session permits 1,000 packets, 8 MiB of captured bytes and 1 MiB of detached content metadata. The idle timeout is 60 seconds. These local limits remain charged while forwarding leases use original packets, including after expiry or shutdown; they do not replace producer-wide metadata/backing-allocation accounting.

Mail retention rejects incoming work at capacity without evicting other sessions or silently removing oldest packets. Overflow or integrity failure clears incomplete raw retention and reports known packet loss. Native pages are retired without reentering the assembler; a bounded failed-generation barrier still rejects old payload and the same opening SYN until teardown, a distinct opening SYN or the original idle deadline. Failed input cannot refresh that deadline. Live expiry uses the owned clock; replay uses capture-time high water, so backward timestamps and wall time cannot revive or prematurely expire replay state. Forwarding preserves original capture provenance and uses the current producer policy checks. Body previews require explicit capture enablement; sender, recipient and subject values are absent from default hunter diagnostics. Session/packet/byte/expiry/abort gauges and counters are owner-local; analysis notices and known queue losses remain separate from transport failure accounting. Broader IMAP/POP3 hunter mode wiring and common event-path integration remain separate work.

SMTP reader factories and the hunter share bounded control state observed in native TCP delivery order, before parser workers run. A DATA completion requires a captured, correctly associated 354 reply before message content; rejected or unavailable approval cannot authorize a message. Dot transparency and folded headers affect decoded metadata while original bytes remain retained for integrity comparison. A successful STARTTLS reply ends plaintext parsing and hunter mail retention; later encrypted bytes cannot satisfy content filters. The same control rules govern general event SMTP reconstruction; completed-message remote selection and IMAP/POP3 hunter integration remain separate work.

General event SMTP reconstruction retains authorizing server replies, including provisional multiline replies, alongside client command and DATA evidence. Partial or filtered approval contributes conservative provenance to completion while the final client byte supplies its timestamp. Synchronous parsing queries approval without waiting under the runtime lock. Input, retained raw evidence and control representation share the existing 1 MiB connection framing budget; transformed preview and metadata backing allocations still require broader accounting. Captured SYN/SYN-ACK establishes direction on custom ports; ambiguous captures without reliable role evidence remain unavailable. Late SMTP classification after earlier unclassified payload is refused because its original cross-direction control order is unavailable. Implicit TLS ports and successful STARTTLS cannot produce plaintext SMTP fields.

General event reassembly and hunter SMTP now use exact local observation keys with original network endpoints. Length-delimited source fields preserve producer, epoch, file argument/section/interface, known-zero identifiers and ordered VLAN/VXLAN/ESP facts. An explicit observation domain groups physical mirrors while retaining logical input and encapsulation identity. Private layer fields are encoded explicitly rather than being lost through generic JSON serialization. These keys are local provenance identities, not wire formats or authorization grants.
