# TLS Inspection {#tls-inspection}

The TLS analyzer inspects handshake messages without decrypting traffic. It extracts connection metadata from ClientHello and ServerHello messages, including SNI, cipher suites, and TLS fingerprints.

## TLS Handshake Analysis {#tls-handshake-analysis}

<!-- i18n:skip -->

<figure id="fig-tls-handshake">

<!-- i18n:skip -->

```mermaid
sequenceDiagram
    participant Client
    participant Server

    Client->>Server: ClientHello (SNI, cipher suites, extensions)
    Note right of Client: JA3 fingerprint computed
    Server-->>Client: ServerHello (selected cipher, extensions)
    Note right of Server: JA3S fingerprint computed
    Server-->>Client: Certificate (server certificate chain)
    Server-->>Client: ServerHelloDone
    Client->>Server: ClientKeyExchange
    Client->>Server: ChangeCipherSpec
    Client->>Server: Finished
    Server-->>Client: ChangeCipherSpec
    Server-->>Client: Finished
    Note over Client,Server: Encrypted application data
```

<figcaption>TLS handshake analysis and fingerprinting.</figcaption>

<!-- i18n:skip -->

</figure>

lippycat captures and parses the unencrypted handshake messages at the start of every TLS connection, as illustrated in {{#figure fig-tls-handshake}}.

Start TLS capture:

<!-- i18n:skip -->

```bash
sudo lc sniff tls -i eth0
```

Filter by Server Name Indication (SNI):

For a specific domain:

<!-- i18n:skip -->

```bash
sudo lc sniff tls -i eth0 --sni example.com
```

For a wildcard:

<!-- i18n:skip -->

```bash
sudo lc sniff tls -i eth0 --sni "*.example.com"
```

For bulk filtering from a file:

<!-- i18n:skip -->

```bash
sudo lc sniff tls -i eth0 --sni-file domains.txt
```

TLS event mode (`--forward-mode events`) reconstructs complete native hellos before applying SNI or JA3/JA3S/JA4 selection. It supports TCP splits, handshakes spanning TLS records and several hellos in one record or TCP payload. The configured `--tls-port` values govern both capture and this dedicated event profile; each completed hello is selected separately.

Pending TLS event framing uses the existing shared `events.reassembly.max_retained_bytes` allowance and connection bounds. A capture-policy generation change resets pending interpretation, so earlier bytes cannot supply a later generation’s positive match. Missing, conflicting or refused bytes cannot establish hello fields.

Dedicated `hunt tls` packet mode reconstructs split and coalesced hellos and forwards each selected original packet once, preserving its bytes, lengths, timestamps and source identity. Originals wait in capture order until every message owner is resolved, including shared TLS record headers and an incomplete successor message. Native framing requires an observed SYN; midstream data can forward only through independently captured IP or explicit no-filter authority.

Each message owner needs a surviving captured SNI or JA3/JA3S/JA4 match, unless original-local IP or explicit no-filter policy independently selects that original. Alternatives within one owner are combined, while every owner must remain selected. Flat inherited filter IDs contain only IDs common to every owner. Captured predicate lifetimes are checked again at producer admission and sealing; newly added or re-added rules cannot select older bytes. Final policy rejection remains distinct from analysis failure and packet loss.

Native TLS packet retention shares `events.reassembly.max_retained_bytes` (default 64 MiB) across original bytes, provenance, ownership graphs, selection proofs, reassembly pages and parser state. It uses the existing 100,000-session and five-minute idle bounds, with a combined 1 MiB application-retention limit per connection across both directions. The aggregate byte allowance is shared, not a separate allowance for each namespace or connection. It includes reusable bounded namespace workspace; totals below the native reservation minimum are rejected before startup. No new resource defaults are introduced.

Typed TLS packet metadata is published only when one original contains exactly one complete validated hello; split or coalesced originals remain flow-only. The generic `hunt` packet matcher still requires exactly one complete hello in its immediate payload. The shared framer also serves tap and processor event analysis. Original-contribution packet selection is available in dedicated `hunt tls` and `tap tls`.

The dedicated TLS event profile has a versioned selection fingerprint. Retained event directories created under the earlier generic TLS profile remain bound to that original profile and are refused under the new fingerprint; drain them using their original profile before switching. They are not silently relabeled. This changes neither the event wire format nor the retained-store format.

## ECH offer visibility {#ech-offer-visibility}

lippycat reports the presence of the `encrypted_client_hello` extension (65037) in a completely framed outer ClientHello. This includes GREASE offers. It does not prove server acceptance, reveal the encrypted inner ClientHello, or identify an application. See [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html).

The TLS capture summary reports `ECH offered / ClientHello`. The counting unit is a complete ClientHello accepted by the shared analysis runtime, before display-content filters. TCP segmentation and TLS-record fragmentation are reassembled; TCP retransmissions are counted once. Distinct ClientHellos on the same connection, including retries after HelloRetryRequest, count separately. Capture beginning midstream can contribute when a complete ClientHello is recovered; missing or malformed framing contributes no denominator. These are observation counts, not unique connections.

Packet metadata uses `ClientHelloObserved` to qualify `ECHOffered`: false observation availability means unknown, not an observed absence. ServerHello-only captures and older peers without these fields remain unknown. Typed TLS events and `ssl.log` carry `client_hello_count` and `ech_offered_count`; `ech_offered` is unset when no complete ClientHello evidence is available. Log coalescing preserves the counts. Packet-mode processors count at the processor; event-mode hunters count at the hunter. Relaying, transport retries, and subscriber fan-out do not create capture observations.

In the TUI, the HTTPS/TLS Statistics card reports the fraction over retained canonical TLS events and labels rows without ClientHello evidence separately. This window can be incomplete after retention eviction or event delivery loss. Packet and event details preserve unknown values; Events filters such as `ech_offered:true`, `ech_offered:false`, and `client_hello_count:>=1` only match available evidence. Durable logs can also omit observations after queue overflow or I/O failure; do not interpret a missing row as an observed negative.

## JA3 and JA3S Fingerprinting {#ja3-and-ja3s-fingerprinting}

JA3 creates a fingerprint of a TLS client by hashing the following fields from the ClientHello message:

<!-- i18n:skip -->

```
TLS Version | Cipher Suites | Extensions | Elliptic Curves | EC Point Formats
```

These fields are concatenated and MD5-hashed to produce a 32-character fingerprint. Because different applications construct their ClientHello differently (different cipher suite orderings, different extensions), the JA3 fingerprint identifies the client software regardless of IP address.

JA3S applies the same concept to the ServerHello, fingerprinting the server's response (TLS version, selected cipher suite, extensions).

TLS hello fields and fingerprints are published only after complete, unambiguous framing validation. Duplicate extensions, malformed enclosing lengths and malformed SNI, supported-group, point-format, signature-algorithm, ALPN or supported-version vectors are rejected. Unknown extension bodies remain opaque. Valid older hellos without extensions still receive fingerprints. Packet-local filtering needs a complete hello in the packet; stream event analysis can assemble TLS records and TCP segments. A HelloRetryRequest retains its own JA3S fingerprint but does not complete correlation, mark a TLS event as established or initialize final decryption keys.

JA3 and JA3S use the hello’s wire legacy version, independently of the advertised or selected version shown as `Version`. Canonical JA3S preserves every server extension ID in wire order, including GREASE values; client JA3 excludes GREASE. Earlier builds could use the selected TLS 1.3 version in JA3S or omit server GREASE extensions. Regenerate affected stored JA3S values and `tls_ja3s` filters using the corrected recipe; legacy and corrected fingerprints are not matched interchangeably.

lippycat computes both automatically:

| Field            | Description                  | JSON Path                  |
| ---------------- | ---------------------------- | -------------------------- |
| JA3 String       | Raw fingerprint input        | `.TLSData.JA3String`       |
| JA3 Fingerprint  | MD5 hash                     | `.TLSData.JA3Fingerprint`  |
| JA3S String      | Raw server fingerprint input | `.TLSData.JA3SString`      |
| JA3S Fingerprint | MD5 hash                     | `.TLSData.JA3SFingerprint` |
| JA4 Fingerprint  | Modern fingerprint format    | `.TLSData.JA4Fingerprint`  |

> **JA4 compatibility note:** Builds containing the standards-correctness fix
> use SHA-256 (truncated to 12 hexadecimal characters) and the first/last ALPN
> character transformation required by JA4. Fingerprints produced by older
> lippycat builds used a non-standard truncated MD5 value and may also encode
> ALPN differently. Replace stored JA4 fingerprints and `tls_ja4` filters with
> values generated by a conforming JA4 implementation. lippycat does not
> silently match both formats. A runtime compatibility warning is not emitted
> because legacy and standard values have the same syntax and cannot be
> distinguished reliably.

**Filter by known fingerprint:**

To capture traffic matching a known malware JA3 fingerprint:

<!-- i18n:skip -->

```bash
sudo lc sniff tls -i eth0 --ja3 "e7d705a3286e19ea42f587b344ee6865"
```

To load multiple fingerprints from a threat intelligence file:

<!-- i18n:skip -->

```bash
sudo lc sniff tls -i eth0 --ja3-file known-bad-ja3.txt
```

**Build a fingerprint inventory:**

To list unique JA3 fingerprints with SNI:

<!-- i18n:skip -->

```bash
sudo lc sniff tls -i eth0 2>/dev/null | \
  jq -r 'select(.TLSData.HandshakeType == "ClientHello") |
    [.SrcIP, .TLSData.SNI, .TLSData.JA3Fingerprint] | @tsv' | \
  sort -u
```

## TLS Metadata Fields {#tls-metadata-fields}

| Field           | Description                                | JSON Path                  |
| --------------- | ------------------------------------------ | -------------------------- |
| Handshake Type  | ClientHello, ServerHello, Certificate      | `.TLSData.HandshakeType`   |
| TLS Version     | Negotiated version (e.g., "TLS 1.3")       | `.TLSData.Version`         |
| SNI             | Server Name Indication                     | `.TLSData.SNI`             |
| Cipher Suites   | Offered cipher suites (ClientHello)        | `.TLSData.CipherSuites`    |
| Selected Cipher | Chosen cipher suite (ServerHello)          | `.TLSData.SelectedCipher`  |
| ALPN Protocols  | Application protocols (e.g., h2, http/1.1) | `.TLSData.ALPNProtocols`   |
| Handshake Time  | ClientHello to ServerHello latency (ms)    | `.TLSData.HandshakeTimeMs` |
| Risk Score      | Security risk assessment (0.0-1.0)         | `.TLSData.RiskScore`       |

## Common TLS Investigations {#common-tls-investigations}

**Detect weak TLS versions:**

<!-- i18n:skip -->

```bash
sudo lc sniff tls -i eth0 2>/dev/null | \
  jq -r 'select(.TLSData.Version == "TLS 1.0" or .TLSData.Version == "TLS 1.1") |
    [.Timestamp, .SrcIP, .DstIP, .TLSData.SNI, .TLSData.Version] | @tsv'
```

**Correlate ClientHello with ServerHello:**

lippycat correlates handshake pairs when `--track-connections` is enabled (the default). Correlated pairs include the handshake latency:

<!-- i18n:skip -->

```bash
sudo lc sniff tls -i eth0 2>/dev/null | \
  jq -r 'select(.TLSData.CorrelatedPeer) |
    [.Timestamp, .TLSData.SNI, (.TLSData.HandshakeTimeMs|tostring) + "ms"] |
    @tsv'
```

**High-risk connections:**

<!-- i18n:skip -->

```bash
sudo lc sniff tls -i eth0 2>/dev/null | \
  jq -r 'select(.TLSData.RiskScore > 0.5) |
    [.Timestamp, .SrcIP, .TLSData.SNI, .TLSData.Version,
     "risk=" + (.TLSData.RiskScore|tostring)] | @tsv'
```
