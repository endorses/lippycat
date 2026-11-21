# DNS Analysis {#dns-analysis}

The DNS analyzer correlates queries with their responses and measures resolution latency.

Generic `hunt` DNS field matching remains packet-local and requires a complete valid UDP message or exactly one complete length-prefixed TCP message. Dedicated `hunt dns` packet mode also reconstructs split and coalesced TCP messages within its shared retention limits. It matches question names, answer owner names and CNAME targets, retaining and forwarding each original captured packet at most once. It does not forward synthetic reconstructed packets. Link padding outside the declared IP envelope is permitted.

Dedicated TCP DNS field selection requires an observed SYN to establish the framing generation; data without that SYN needs independently captured IP or explicit no-filter authority, without inferring a message boundary. A coalesced original requires a surviving DNS match for every message it contains, unless independently captured IP or explicit no-filter policy authorizes that original. Inherited filter IDs include only IDs common to every message owner. Capture-predicate lifetimes are rechecked at producer admission and sealing. Final policy rejection is distinct from analysis failure and packet loss.

Native DNS query correlation and TCP framing combine the supplied source identity with the independently checked VLAN and owned tunnel prefix. A supplied empty encapsulation stamp cannot hide the actual packet prefix. Different prefixes cannot lend query authority or partial TCP bytes to one another; they share the existing retention limits.

Dedicated `tap dns` selects validated UDP messages and reconstructed split or coalesced TCP messages, delivering each selected original once in capture order without changing its bytes, lengths, timestamps or source identity. Every message owner sharing an original must remain selected; alternatives are grouped per owner and flat inherited IDs include only IDs common to every owner. Captured management-rule lifetimes are rechecked at admission and final sealing. Native TCP framing requires an observed SYN; midstream data needs independently captured IP or explicit no-filter authority.

In `tap dns`, local `--domain` and `--domains-file` patterns form one family of alternatives. Every completed owner must match at least one local pattern as well as management selection; IP or no-filter authority cannot bypass this requirement for midstream, opaque or unresolved data. Local matches use only validated wire question names, answer owner names and CNAME targets, never names inferred by query correlation. Without local patterns, independent IP and explicit no-filter selection retain their usual behavior. Unavailable UDP source identity disables query correlation but does not prevent validated wire-domain selection; ordinary capture supplies source identity.

Native `tap dns` retention shares `events.reassembly.max_retained_bytes` (default 64 MiB) across originals, provenance, framing, correlation and selection proofs, with the existing 100,000-session bound. Query correlation retains its existing pending-query and byte sublimits inside that total. Expiry uses the resolved DNS query-correlation age. Reusable bounded namespace workspace is precharged; totals below the native reservation minimum fail before startup. Replay expiry follows capture-time high-water progress and EOF, and each replay pass starts with fresh native DNS state after pending work drains.

The native source enriches each completed DNS message once before positive selection. Canonical notices are emitted only by processor analysis, avoiding duplicate source notices. Missing, conflicting or malformed bytes cannot establish domain matches; normal nonmatches and final policy rejection remain distinct from analysis failure and packet loss. These guarantees apply to dedicated DNS capture.

## Query/Response Correlation {#queryresponse-correlation}

lippycat matches DNS queries to their responses using the transaction ID (a 16-bit identifier in the DNS header), as shown in {{#figure fig-dns-query-response}}. When a response is correlated, the `QueryResponseTimeMs` field shows the round-trip time in milliseconds.

<!-- i18n:skip -->

<figure id="fig-dns-query-response">

<!-- i18n:skip -->

```mermaid
sequenceDiagram
    participant Client
    participant Resolver

    Client->>Resolver: Query (TxID: 0xA1B2, A record for example.com)
    Resolver-->>Client: Response (TxID: 0xA1B2, 93.184.216.34, TTL=3600)
    Note right of Client: RTT measured
```

<figcaption>DNS query and response correlation.</figcaption>

<!-- i18n:skip -->

</figure>

Start DNS capture:

<!-- i18n:skip -->

```bash
sudo lc sniff dns -i eth0
```

Filter by domain:

For an exact domain:

<!-- i18n:skip -->

```bash
sudo lc sniff dns -i eth0 --domain example.com
```

For wildcard matching:

<!-- i18n:skip -->

```bash
sudo lc sniff dns -i eth0 --domain "*.example.com"
```

Load domain patterns from a file for bulk monitoring:

<!-- i18n:skip -->

```bash
sudo lc sniff dns -i eth0 --domains-file watchlist.txt
```

## DNS Metadata Fields {#dns-metadata-fields}

Each DNS packet includes structured metadata:

| Field           | Description                         | JSON Path                      |
| --------------- | ----------------------------------- | ------------------------------ |
| Transaction ID  | Query/response correlator           | `.DNSData.TransactionID`       |
| Query Name      | Domain being queried                | `.DNSData.QueryName`           |
| Query Type      | Record type (A, AAAA, MX, etc.)     | `.DNSData.QueryType`           |
| Response Code   | NOERROR, NXDOMAIN, SERVFAIL, etc.   | `.DNSData.ResponseCode`        |
| Answers         | Array of answer records             | `.DNSData.Answers[]`           |
| RTT             | Query-to-response latency (ms)      | `.DNSData.QueryResponseTimeMs` |
| Tunneling Score | DNS tunneling probability (0.0-1.0) | `.DNSData.TunnelingScore`      |

## Common DNS Investigations {#common-dns-investigations}

**Find slow DNS resolutions:**

<!-- i18n:skip -->

```bash
sudo lc sniff dns -i eth0 2>/dev/null | \
  jq -r 'select(.DNSData.IsResponse and .DNSData.QueryResponseTimeMs > 100) |
    [.Timestamp, .DNSData.QueryName, (.DNSData.QueryResponseTimeMs|tostring) + "ms"] |
    @tsv'
```

**Monitor NXDOMAIN responses (non-existent domains):**

<!-- i18n:skip -->

```bash
sudo lc sniff dns -i eth0 2>/dev/null | \
  jq -r 'select(.DNSData.ResponseCode == "NXDOMAIN") |
    [.Timestamp, .SrcIP, .DNSData.QueryName] | @tsv'
```

**Track specific record types:**

For MX record lookups (email server discovery):

<!-- i18n:skip -->

```bash
sudo lc sniff dns -i eth0 2>/dev/null | \
  jq -r 'select(.DNSData.QueryType == "MX") |
    [.Timestamp, .DNSData.QueryName, (.DNSData.Answers[]?.Data // "pending")] |
    @tsv'
```

For TXT records, which are often used for SPF, DKIM, and domain verification:

<!-- i18n:skip -->

```bash
sudo lc sniff dns -i eth0 2>/dev/null | \
  jq 'select(.DNSData.QueryType == "TXT")'
```

## DNS Tunneling Detection {#dns-tunneling-detection}

lippycat includes entropy-based DNS tunneling detection. Tunneling encodes data in DNS queries, producing domain names with unusually high entropy (randomness). The analyzer scores each query from 0.0 (normal) to 1.0 (highly suspicious):

To flag potential DNS tunneling:

<!-- i18n:skip -->

```bash
sudo lc sniff dns -i eth0 --detect-tunneling 2>/dev/null | \
  jq -r 'select(.DNSData.TunnelingScore > 0.7) |
    [.Timestamp, .SrcIP, .DNSData.QueryName,
     "score=" + (.DNSData.TunnelingScore|tostring)] | @tsv'
```

High-entropy queries (long, random-looking subdomains) combined with high query volume to a single domain are strong indicators of DNS tunneling or data exfiltration.

## Structured DNS security notices {#structured-dns-security-notices}

`--dns-notices` enables typed DNS tunneling findings independently of command hooks. It is off by default for generic capture; DNS subcommands retain their `--detect-tunneling` option, enabled by default. A configured `--tunneling-command` retains the legacy default detector policy. `--dns-notice-threshold` (default `0.7`) and `--dns-notice-debounce` (default `5m`) control the shared decision policy; existing processor/tap threshold and debounce options remain aliases.

Enable a notice log without running an external command:

<!-- i18n:skip -->

```bash
sudo lc tap dns -i eth0 --insecure --dns-notices \
  --log-dir ./logs --log-streams notice --log-format json
```

Each `dns.tunneling` notice has schema version `1`, category `security`, severity `warning`, and status `triggered`. It records the domain, heuristic score, threshold, entropy, retained unique subdomains and source addresses, and a reference to the triggering flow. `queries` preserves the legacy count of DNS observations, including responses. The score is evidence for investigation, not proof of tunneling. A domain finding can aggregate several observations; its bounded evidence references are not a complete packet inventory. Truncation flags identify retained lower bounds.

Detector state and debounce use capture timestamps, making offline findings reproducible. `--dns-analysis-ports` selects eligible ports. `--dns-notice-max-domains` bounds tracked domains globally across capture scopes; `--dns-notice-max-subdomains` and `--dns-notice-max-source-ips` bound evidence per domain; `--dns-notice-retention` expires state by capture time. Hunters, capture epochs, interfaces, and offline inputs have separate observation scopes. Overlapping private addresses do not combine their findings.

Packet forwarding delegates findings to the upstream analysis authority. A packet-forwarding hop rejects event-only children; the child must explicitly permit packet fallback or use an event-forwarding route. Event forwarding produces findings at the edge; receiving or relaying a notice does not rescore DNS or execute a command. TUI Events show notices in All and DNS scopes. Filters include `kind:notice`, `detector:dns.tunneling`, `score:>=0.7`, and `domain:example.test`. Subscriber policy removes cross-flow source-address lists and references unless sensitive fields are authorized, setting `evidence_redacted=true` independently of capacity truncation.

`process` and `tap` command hooks accept only fresh local detector findings. Notice transport retries, received-notice recovery, and event ingress WAL replay do not execute them. Explicit local PCAP reanalysis can create a fresh finding and run a configured command; `sniff` and offline `watch` do not own a command worker. Existing substitutions are preserved. Actions have a bounded queue of `128`, a process-lifetime identity limit of `65536`, and an output limit of `64 KiB`; exhaustion and failures are reported separately from notices. Async command success, file-log durability, and best-effort TUI delivery are distinct outcomes. Exactly-once external actions across crashes are not promised.

`lc show status` includes `dns_notices` when the notice policy is configured; `enabled` identifies local canonical detection. Counters separate emitted, suppressed, and dropped findings and dropped actions from command completion, failure, duplicates, queue depth, and process-lifetime identity accounting. `log_dropped`, `log_errors`, `dispatcher_sink_dropped`, and `dispatcher_sink_errors` are shared sink totals across all streams. A relay can receive notices while its local detector is disabled.

The hunter’s packet-mode DNS tunneling analyzer belongs to the capture lifetime. Transport-only reconnects preserve its evidence. Reopening capture handles, including for changed processor exclusions, resets that evidence after the old readers join. Queued packets captured at or before the boundary still provide parsed DNS metadata but cannot seed the new detector. Dedicated `hunt dns` TCP reconstruction does not widen the generic hunter’s packet-local DNS matcher.

`dns_notices` carries four independent diagnostic metadata groups: `runtime_counters` for emitted, suppressed, dropped and action-dropped findings; `command_counters` for completed, failed, dropped, duplicate and ignored actions; `log_counters` for shared log observations; and `dispatcher_counters` for shared dispatcher sink observations. The runtime and dispatcher retain their own existing lifetimes. Command and log sinks receive new epochs when constructed. Runtime reset and EOF retain runtime counts; log callbacks already admitted before close may finish later under the same sink epoch. Command queue depth and retained identity count remain current gauges.

Metadata version `1` with a nonempty `counter_epoch` qualifies measured zero and false overflow. Missing metadata, an empty epoch or an unsupported version is unavailable. Counts clamp at `MaxUint64` (`18446744073709551615`); reaching it exactly remains exact, while positive overflow sets the owner’s sticky `counters_saturated` lower-bound marker. Each owner has its own marker. Reading or publishing these groups grants no action authority and cannot modify source counters. Log counts cover all registered streams, and dispatcher sink counts cover all registered sinks; they are not unique DNS losses. These observations remain separate from packet loss, rates, health, flow control and command completion bookkeeping. Status JSON exposes these diagnostic groups.
