# Distributed Architecture Overview {#distributed-architecture-overview}

lippycat's distributed mode lets you capture traffic across multiple network segments and aggregate it to a central point for analysis. This chapter explains the architecture, when to use it, and how to choose the right deployment topology.

## Why Distribute Capture? {#why-distribute-capture}

A single capture point only sees traffic on its own network segment. In real-world networks, interesting traffic flows through multiple segments — data centers, branch offices, DMZs, cloud regions. Distributed capture solves three problems:

1. **Multi-segment visibility**: Deploy hunters wherever traffic flows. A central processor aggregates everything into a single view.
2. **Scalability**: Spread capture load across many lightweight agents instead of one overloaded machine.
3. **Separation of concerns**: Capture in restricted zones (DMZ, production), analyze from a monitoring zone. Hunters need `CAP_NET_RAW`; the processor doesn't.

## The Hunter/Processor Model {#the-hunterprocessor-model}

{{#figure fig-distributed-architecture}} shows how lippycat's two distributed node types connect to output channels:

- **Hunters** capture packets at the network edge and forward them to a processor via gRPC. They're lightweight (~50MB RAM) and designed to run on every network segment you want to monitor.
- **Processors** receive packets from multiple hunters, perform protocol analysis, write PCAP files, and serve TUI clients for real-time monitoring.

<!-- i18n:skip -->

<figure id="fig-distributed-architecture">

<!-- i18n:skip -->

```mermaid
---
config:
  layout: dagre
  look: classic
---
flowchart TB
    subgraph Edge["Distributed Hunters"]
        direction LR
        H1[Hunter<br/>datacenter-1]
        H2[Hunter<br/>datacenter-2]
        H3[Hunter<br/>branch-office]
    end

    subgraph Processor["Processor Node"]
        P[Processor<br/>monitor.internal:55555]
        VIRT[Virtual Interface<br/>lc0]
    end

    subgraph Outputs[" "]
        direction LR
        subgraph Tools["Analysis Tools"]
            direction LR
            WS[Wireshark]
            TD[tcpdump]
            SNORT[Snort/Zeek]
        end

        PCAP[(PCAP Files)]

        subgraph Clients["Monitoring Clients"]
            direction LR
            TUI1[TUI Client]
            TUI2[TUI Client]
        end
    end

    H1 -->|gRPC/TLS| P
    H2 -->|gRPC/TLS| P
    H3 -->|gRPC/TLS| P
    VIRT --> Tools
    P --> PCAP
    P <-->|gRPC/TLS| Clients
```

<figcaption>Distributed capture architecture and output channels.</figcaption>

<!-- i18n:skip -->

</figure>

**Data flow**: Hunters batch packets (default: 64 per batch) and stream them to the processor over gRPC. The processor writes to PCAP, broadcasts to TUI subscribers, injects into virtual interfaces, and optionally forwards upstream.

### Packet and Event Forwarding {#packet-and-event-forwarding}

Each hunter or forwarding tap session uses one canonical upstream
representation:

| Mode                | Analysis authority | Sent upstream                                                | Central capabilities                                                 |
| ------------------- | ------------------ | ------------------------------------------------------------ | -------------------------------------------------------------------- |
| `packets` (default) | Processor          | Selected raw packets                                         | PCAP, packet views, virtual interface, reanalysis, normalized events |
| `events`            | Hunter or tap      | Negotiated normalized metadata; no raw bytes or file content | Event views, structured logs, and authorized metadata consumers      |

Event mode reduces bandwidth and raw-content exposure, but the receiver cannot
reconstruct packet evidence or repeat packet-dependent analysis. Use a tap with
local PCAP retention when both centralized metadata and edge evidence are
required. Event API and analysis capabilities are negotiated. Bound event modes
reject packet fallback; only unbound `memory-only` compatibility mode may
explicitly permit a logged fallback.
In hierarchical event mode, processors retain origin identity and use a
recoverable spool and acknowledgement boundary for each forwarding hop.

There's also a third node type:

- **Tap** combines hunter and processor in a single process. It captures locally and provides all processor capabilities without gRPC overhead between capture and processing. See [Chapter 9](tap.md) for details.

## Network Topologies {#network-topologies}

### Hub-and-Spoke {#hub-and-spoke}

In the simplest topology, all hunters connect directly to one processor ({{#figure fig-hub-and-spoke}}):

<!-- i18n:skip -->

<figure id="fig-hub-and-spoke">

<!-- i18n:skip -->

```mermaid
flowchart TB
    H1[Hunter 1] -->|gRPC/TLS| P
    H2[Hunter 2] -->|gRPC/TLS| P
    H3[Hunter 3] -->|gRPC/TLS| P

    subgraph P[Processor]
        direction TB
        A[Aggregation]
        F[Filtering]
        W[PCAP Writing]
    end
```

<figcaption>Hub-and-spoke capture topology.</figcaption>

<!-- i18n:skip -->

</figure>

**When to use**: Small to medium deployments (up to ~50 hunters), single site, simple requirements.

Processor:

<!-- i18n:skip -->

```bash
lc process --listen :55555 --write-file /var/capture/all.pcap \
  --tls-cert server.crt --tls-key server.key
```

Hunters:

<!-- i18n:skip -->

```bash
sudo lc hunt --processor processor:55555 -i eth0 --tls-ca ca.crt
```

### Hierarchical {#hierarchical}

Multi-tier architecture for geographic or network segmentation. Edge processors aggregate locally and forward to regional or central processors, as shown in {{#figure fig-hierarchical-topology}}:

<!-- i18n:skip -->

<figure id="fig-hierarchical-topology">

<!-- i18n:skip -->

```mermaid
flowchart LR
    subgraph Site1["Site A"]
        H1[Hunter 1] --> E1[Edge Processor]
        H2[Hunter 2] --> E1
    end

    subgraph Site2["Site B"]
        H3[Hunter 3] --> E2[Edge Processor]
        H4[Hunter 4] --> E2
    end

    E1 -->|gRPC/TLS| R[Regional Processor]
    E2 -->|gRPC/TLS| R
    R -->|gRPC/TLS| C[Central Processor]
```

<figcaption>Hierarchical capture topology.</figcaption>

<!-- i18n:skip -->

</figure>

**When to use**: Multi-site deployments, geographic distribution, DMZ/internal segmentation, gradual aggregation with filtering at each tier.

Central processor:

<!-- i18n:skip -->

```bash
lc process --listen :55555 --write-file /var/capture/central.pcap \
  --tls-cert server.crt --tls-key server.key
```

Regional processor (forwards to central):

<!-- i18n:skip -->

```bash
lc process --listen :55555 --processor central:55555 \
  --tls-cert server.crt --tls-key server.key --tls-ca ca.crt
```

Edge processor (forwards to regional):

<!-- i18n:skip -->

```bash
lc process --listen :55555 --processor regional:55555 \
  --tls-cert server.crt --tls-key server.key --tls-ca ca.crt
```

Hierarchy depth is limited to 10 levels. Keep it at 3 or fewer for optimal performance (each hop adds ~500ms to management operations).

### Multi-Processor {#multi-processor}

Distribute hunters across multiple independent processors for load distribution, as shown in {{#figure fig-multi-processor-topology}}:

<!-- i18n:skip -->

<figure id="fig-multi-processor-topology">

<!-- i18n:skip -->

```mermaid
flowchart LR
    H1["Hunters 1-50"] --> P1[Processor 1]
    H2["Hunters 51-100"] --> P2[Processor 2]
    H3["Hunters 101-150"] --> P3[Processor 3]
```

<figcaption>Capture divided across independent processors.</figcaption>

<!-- i18n:skip -->

</figure>

**When to use**: Very large deployments where a single processor can't handle all traffic, or when you want independent monitoring domains.

### DMZ Segmentation {#dmz-segmentation}

Capture from both DMZ and internal networks using hierarchical forwarding through the firewall, as shown in {{#figure fig-dmz-topology}}:

<!-- i18n:skip -->

<figure id="fig-dmz-topology">

<!-- i18n:skip -->

```mermaid
flowchart TB
    subgraph DMZ["DMZ"]
        DH1[Hunter: web-01]
        DH2[Hunter: web-02]
        DP[DMZ Processor]
    end

    subgraph Internal["Internal Network"]
        IH1[Hunter: app-01]
        IH2[Hunter: db-01]
        IP[Central Processor]
    end

    DH1 --> DP
    DH2 --> DP
    DP -->|"firewall (port 55555)"| IP
    IH1 --> IP
    IH2 --> IP
```

<figcaption>Capture across DMZ and internal network segments.</figcaption>

<!-- i18n:skip -->

</figure>

The DMZ processor forwards aggregated traffic through a single firewall port to the internal processor, which merges it with internal captures. This means:

- Hunters in the DMZ never need direct access to the internal network
- Only one firewall rule is needed (DMZ processor → internal processor on port 55555)
- The internal processor has a unified view of both zones

**When to use**: Security-sensitive environments where capture spans trust boundaries.

## Security Model {#security-model}

All gRPC connections use **TLS by default**. You must explicitly pass `--insecure` to disable encryption (blocked when `LIPPYCAT_PRODUCTION=true`).

Three security modes are available:

| Mode           | Processor Flags                                            | Hunter Flags                          | Protection                              |
| -------------- | ---------------------------------------------------------- | ------------------------------------- | --------------------------------------- |
| **Server TLS** | `--tls-cert`, `--tls-key`                                  | `--tls-ca`                            | Encrypted, hunter verifies processor    |
| **Mutual TLS** | `--tls-cert`, `--tls-key`, `--tls-ca`, `--tls-client-auth` | `--tls-cert`, `--tls-key`, `--tls-ca` | Encrypted, both sides verify each other |
| **Insecure**   | `--insecure`                                               | `--insecure`                          | No encryption (testing only)            |

**Recommendation**: Use mutual TLS in production. It prevents unauthorized hunters from connecting to your processor.

For certificate generation and management, see [Chapter 13: Security](../part5-advanced/security.md).

## Choosing the Right Mode {#choosing-the-right-mode}

Not every deployment needs the full distributed architecture. Here's a decision framework:

| Scenario                                       | Recommended Mode            | Why                                            |
| ---------------------------------------------- | --------------------------- | ---------------------------------------------- |
| Quick packet inspection                        | `lc sniff`                  | CLI output, no infrastructure needed           |
| Interactive analysis on one machine            | `lc watch live`             | TUI with local capture                         |
| VoIP monitoring, single machine                | `lc tap voip`               | Per-call PCAP, TUI, no gRPC setup              |
| Capture from 2+ network segments               | `lc hunt` + `lc process`    | Only way to see traffic from multiple segments |
| Edge node with local TUI + central aggregation | `lc tap` with `--processor` | Standalone capture with upstream forwarding    |
| Large-scale multi-site monitoring              | Hierarchical processors     | Regional aggregation before central            |

**Migration path**: Start with `sniff` or `tap` on a single machine. When you need multi-segment visibility, deploy hunters and a processor. The flag knowledge transfers — most `sniff` flags work on `hunt` too (see [Chapter 7](hunt.md)).

## Capacity Planning {#capacity-planning}

### Hunters {#hunters}

| Resource | Typical Usage      | Notes                                                           |
| -------- | ------------------ | --------------------------------------------------------------- |
| Memory   | ~50MB              | Increases with buffer size and VoIP call buffers                |
| CPU      | Minimal            | Depends on packet rate and GPU acceleration                     |
| Network  | Depends on traffic | VoIP hunters reduce bandwidth by 90%+ with selective forwarding |

### Processors {#processors}

| Resource | Typical Usage           | Notes                                      |
| -------- | ----------------------- | ------------------------------------------ |
| Memory   | ~5-10MB per hunter      | Plus ~2-5MB per TUI subscriber             |
| CPU      | Minimal per hunter      | Protocol detection adds some overhead      |
| Disk I/O | Depends on PCAP writing | SSD/NVMe recommended for high packet rates |
| Network  | Sum of hunter traffic   | Plus TUI subscriber traffic                |

**Rules of thumb**:

- Default `--max-hunters` is 100; adjust based on available RAM
- Each hunter streams ~10,000 packets/sec at peak
- End-to-end latency is typically <100ms
- Heartbeat interval is 5 seconds; stale hunters are cleaned up after 5 minutes

## What Comes Next {#what-comes-next}

- [Chapter 7: Edge Capture with `lc hunt`](hunt.md) — deploying and configuring hunters
- [Chapter 8: Central Aggregation with `lc process`](process.md) — setting up processors
- [Chapter 9: Standalone Mode with `lc tap`](tap.md) — when you want both in one binary
- [Chapter 13: Security](../part5-advanced/security.md) — TLS/mTLS certificate setup
