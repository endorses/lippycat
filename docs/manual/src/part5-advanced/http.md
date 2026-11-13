# HTTP Analysis {#http-analysis}

The HTTP analyzer reconstructs request/response pairs from TCP streams and measures response latency.

## Request/Response Correlation {#requestresponse-correlation}

lippycat tracks HTTP conversations by correlating requests with their responses on the same TCP connection. When correlation succeeds, the `RequestResponseTimeMs` field shows the server response time.

Start HTTP capture:

<!-- i18n:skip -->

```bash
sudo lc sniff http -i eth0
```

Filter by host, path, method, or status code:

Positive HTTP filters require an available field: a wildcard does not match a missing host, method, status, user agent, or content type. Host matching ignores ASCII case, a valid numeric port, and a trailing dot. Path patterns match the escaped path and optional query without percent decoding; local path filters remain case-insensitive. Only `*` is a wildcard; `?` is a literal query delimiter. Conflicting absolute-target and Host authorities make positive host and path views unavailable.

To filter by host:

<!-- i18n:skip -->

```bash
sudo lc sniff http -i eth0 --host "*.example.com"
```

To filter by path pattern:

<!-- i18n:skip -->

```bash
sudo lc sniff http -i eth0 --path "/api/*"
```

To capture only POST and PUT requests:

<!-- i18n:skip -->

```bash
sudo lc sniff http -i eth0 --method "POST,PUT"
```

To capture only error responses:

<!-- i18n:skip -->

```bash
sudo lc sniff http -i eth0 --status "4xx,5xx"
```

To combine filters:

<!-- i18n:skip -->

```bash
sudo lc sniff http -i eth0 --host api.example.com --method POST --status "5xx"
```

## HTTP Metadata Fields {#http-metadata-fields}

| Field         | Description                      | JSON Path                         |
| ------------- | -------------------------------- | --------------------------------- |
| Method        | GET, POST, PUT, DELETE, etc.     | `.HTTPData.Method`                |
| Path          | URL path                         | `.HTTPData.Path`                  |
| Host          | Host header                      | `.HTTPData.Host`                  |
| Status Code   | Response status                  | `.HTTPData.StatusCode`            |
| Content-Type  | Response content type            | `.HTTPData.ContentType`           |
| User-Agent    | Client identifier                | `.HTTPData.UserAgent`             |
| Response Time | Request-to-response latency (ms) | `.HTTPData.RequestResponseTimeMs` |

## Common HTTP Investigations {#common-http-investigations}

**Find slow API responses:**

<!-- i18n:skip -->

```bash
sudo lc sniff http -i eth0 2>/dev/null | \
  jq -r 'select(.HTTPData.Type == "response" and .HTTPData.RequestResponseTimeMs > 500) |
    [.Timestamp, .HTTPData.Host, .HTTPData.Path,
     (.HTTPData.StatusCode|tostring),
     (.HTTPData.RequestResponseTimeMs|tostring) + "ms"] | @tsv'
```

**Monitor error rates:**

<!-- i18n:skip -->

```bash
sudo lc sniff http -i eth0 2>/dev/null | \
  jq -r 'select(.HTTPData.Type == "response") |
    (.HTTPData.StatusCode|tostring|.[0:1]) + "xx"' | \
  sort | uniq -c | sort -rn
```

**Content type analysis:**

<!-- i18n:skip -->

```bash
sudo lc sniff http -i eth0 2>/dev/null | \
  jq -r 'select(.HTTPData.ContentType != null and .HTTPData.ContentType != "") |
    .HTTPData.ContentType' | \
  sort | uniq -c | sort -rn
```

## HTTPS Decryption {#https-decryption}

For HTTPS traffic, lippycat can decrypt application data if you provide a TLS key log file (SSLKEYLOGFILE):

<!-- i18n:skip -->

```bash
sudo lc sniff http -i eth0 --tls-keylog /tmp/sslkeys.log
```

This requires the application to export session keys. See [Security](security.md) for details on TLS decryption setup.

## Body Capture {#body-capture}

By default, HTTP body content is not captured. Enable it for content inspection:

<!-- i18n:skip -->

```bash
sudo lc sniff http -i eth0 --capture-body --max-body-size 65536
```

For keyword matching across many requests, use the Aho-Corasick bulk matcher:

<!-- i18n:skip -->

```bash
sudo lc sniff http -i eth0 --capture-body --keywords-file suspicious-terms.txt
```

## Hunter HTTP Limits {#hunter-http-limits}

The HTTP hunter reconstructs complete messages across TCP segments before applying local content filters and remote HTTP selectors. It forwards original captured packets with their original bytes, lengths, timestamps, and source identity. Every completed message sharing an original must satisfy local filters; remote message-derived evidence must cover every owner. Independent IP or explicit empty-policy selection can forward unavailable HTTP payload only when no local content filter is configured.

Hunter body keyword matching requires `--capture-body` and examines at most `--max-body-size` body bytes (default 65536). Split bodies are reconstructed, and a coalesced next message is excluded. Selection waits for the complete message, including valid chunk framing and trailers; excess body bytes are streamed without enlarging the preview.

Hunter HTTP settings use explicit flags, then `LIPPYCAT_HUNTER_HTTP_*` environment variables, then `hunter.http.*` YAML values, then defaults. The suffixes are `PORTS`, `HOST`, `PATH`, `METHOD`, `STATUS`, `KEYWORDS`, `CAPTURE_BODY`, `MAX_BODY_SIZE`, `BUFFER_BYTES`, `MAX_SESSIONS`, `MAX_HEADER_BYTES`, `TLS_KEYLOG`, and `TLS_KEYLOG_PIPE`; YAML uses the corresponding lowercase keys. Empty selectors clear lower-priority selectors.

HTTPS content selection and TLS key delivery are unavailable in `tap http` and `hunt http`. Nonempty `--tls-keylog` or `--tls-keylog-pipe` settings are rejected before startup. Local sniff and watch decryption are separate features.

Shared HTTP parsing rejects conflicting Content-Length values, Transfer-Encoding combined with Content-Length, unsupported transfer codings, invalid line endings, and malformed chunk framing or trailers. Stream analysis stops the affected direction rather than scanning for another apparent message. Informational, 204, and 304 responses do not consume a body or the next response.

Native HTTP readers and serial event analysis associate responses using captured byte order before output filtering. Informational responses retain the pending request; HEAD responses have no body. A successful CONNECT response or a 101 response makes subsequent bytes opaque in both directions. Bytes following a pending CONNECT or Upgrade request wait for the captured response; a rejected transition resumes HTTP parsing. A partial response cannot acquire a later request. These framing decisions remain active when display tracking is disabled, and also govern dedicated hunter and tap packet selection.

`--http-buffer-bytes` bounds aggregate logical original, framing, metadata, and selection retention (default 67108864 bytes). `--buffer-size` also bounds retained HTTP packet count. `--http-max-sessions` bounds sessions and parser workers (default 1000), and `--http-max-header-bytes` bounds each message’s start/header/trailer sections (default 1048576 bytes). Framing is reserved before worker admission; configurations too small for that reservation fail before capture. These are logical resource limits, not physical Go heap or RSS measurements.

The concrete HTTP packet path supports remote `HTTP_HOST` and `HTTP_URL` selection. Remote URL patterns match the escaped origin path plus optional query, case-sensitively; absolute URL patterns are rejected. Generic packet hunters do not advertise these selectors. With `--forward-mode events`, the dedicated HTTP hunter selects completed HTTP and associated file-metadata events, while retaining independent connection and inventory observations. File content and metadata remain subject to their separate privacy settings. This exclusive event profile rejects raw packet fallback and binds retained output to its completed-message selection profile.

## Dedicated Tap HTTP {#dedicated-tap-http}

Dedicated `tap http` reconstructs complete split and coalesced TCP messages and delivers each selected original once in capture order, preserving bytes, lengths, timestamps and source identity. Every message sharing an original must satisfy local content filters and current management selection. Remote alternatives remain grouped per message; flat inherited IDs contain only IDs common to every owner. Independent IP or explicit no-filter selection may forward unavailable HTTP payload only without local content filters. Captured predicate lifetimes are checked again at admission and final sealing.

Local HTTP filter categories are conjunctive; patterns within a category are alternatives. Body keyword matching requires `--capture-body` and examines only the bounded body preview (default 65536 bytes); URL, query-string and User-Agent keyword matches remain available without body capture. Selection waits for complete framing, including chunks and trailers. EOF drains pending work; each replay pass recreates native framing state, and live policy boundaries join the old parser before admitting a fresh generation.

See [tap HTTP configuration](../part3-distributed/tap.md#http-tap-http) for typed settings, native resource limits and startup validation. Generic tap capture does not acquire these dedicated HTTP selection guarantees.
