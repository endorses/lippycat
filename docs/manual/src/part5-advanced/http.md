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

The HTTP hunter currently filters packet-local metadata. It publishes fields only after complete, valid headers and uses configured ports in both capture and packet selection. Segmented fields and request/response association still require the shared hunter stream-selection path. Forwarded unknown payload does not prove that a content filter matched.

Hunter body keyword matching requires `--capture-body` and examines at most `--max-body-size` bytes of the available body (default 65536). It excludes a coalesced next message. Chunked previews require complete, valid chunk framing; this packet processor does not reconstruct split bodies.

Hunter HTTP settings use explicit flags, then `LIPPYCAT_HUNTER_HTTP_*` environment variables, then `hunter.http.*` YAML values, then defaults. The suffixes are `PORTS`, `HOST`, `PATH`, `METHOD`, `STATUS`, `KEYWORDS`, `CAPTURE_BODY`, `MAX_BODY_SIZE`, `TLS_KEYLOG`, and `TLS_KEYLOG_PIPE`; YAML uses the corresponding lowercase keys. Empty selectors clear lower-priority selectors.

HTTPS content filtering and TLS key delivery are unavailable in the HTTP hunter. Nonempty `--tls-keylog` or `--tls-keylog-pipe` settings are rejected before startup. The local sniff example above does not enable hunter decryption.

Shared HTTP parsing rejects conflicting Content-Length values, Transfer-Encoding combined with Content-Length, unsupported transfer codings, invalid line endings, and malformed chunk framing or trailers. Stream analysis stops the affected direction rather than scanning for another apparent message. Informational, 204, and 304 responses do not consume a body or the next response.

Native HTTP readers and serial event analysis associate responses using captured byte order before output filtering. Informational responses retain the pending request; HEAD responses have no body. A successful CONNECT response or a 101 response makes subsequent bytes opaque in both directions. Bytes following a pending CONNECT or Upgrade request wait for the captured response; a rejected transition resumes HTTP parsing. A partial response cannot acquire a later request. These framing decisions remain active when display tracking is disabled, and do not complete hunter stream selection.
