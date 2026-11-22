# Email Protocol Analysis {#email-protocol-analysis}

The email analyzer supports SMTP, IMAP, and POP3 with session tracking and transaction correlation.

## SMTP Analysis {#smtp-analysis}

SMTP capture tracks the envelope transaction: EHLO, MAIL FROM, RCPT TO, DATA, and server responses. lippycat detects STARTTLS negotiation and authentication attempts, as illustrated in {{#figure fig-smtp-starttls-session}}.

<!-- i18n:skip -->

<figure id="fig-smtp-starttls-session">

<!-- i18n:skip -->

```mermaid
sequenceDiagram
    participant Client
    participant Server

    Server-->>Client: 220 mail.example.com ESMTP
    Client->>Server: EHLO client.local
    Server-->>Client: 250-STARTTLS
    Client->>Server: STARTTLS
    Server-->>Client: 220 Ready
    Note over Client,Server: TLS handshake
    Client->>Server: EHLO client.local
    Client->>Server: AUTH LOGIN
    Server-->>Client: 235 Authenticated
    Client->>Server: MAIL FROM:<alice@example.com>
    Server-->>Client: 250 OK
    Client->>Server: RCPT TO:<bob@example.com>
    Server-->>Client: 250 OK
    Client->>Server: DATA
    Server-->>Client: 354 Start mail input
    Client->>Server: (message body)
    Client->>Server: .
    Server-->>Client: 250 OK
```

<figcaption>SMTP session with STARTTLS and authentication.</figcaption>

<!-- i18n:skip -->

</figure>

Start email capture:

For all email protocols:

<!-- i18n:skip -->

```bash
sudo lc sniff email -i eth0
```

For SMTP only:

<!-- i18n:skip -->

```bash
sudo lc sniff email -i eth0 --protocol smtp
```

To filter by address:

<!-- i18n:skip -->

```bash
sudo lc sniff email -i eth0 --address alice@example.com
```

To filter by sender specifically:

<!-- i18n:skip -->

```bash
sudo lc sniff email -i eth0 --sender alice@example.com
```

To filter by recipient specifically:

<!-- i18n:skip -->

```bash
sudo lc sniff email -i eth0 --recipient bob@example.com
```

For `sniff email`, body preview capture is opt-in and requires `--protocol smtp` or `--protocol pop3`; enabling it with `imap` or `all` is rejected before capture. `email.capture_body` requires a boolean, and `email.max_body_size` accepts integers from `0` through `2147483647`; `0` retains the local `65536`-byte default. Explicit flags override configuration-file values. Negative, fractional and malformed selected values fail startup.

Native SMTP and POP3 previews are bounded by their UTF-8 encoded byte length after sanitization, preserve empty lines, and reset preview content, truncation and size accounting for each message. A preview never ends inside a UTF-8 character. Keyword matching can use only captured preview content within that limit; keywords never enable body capture implicitly.

Standalone `sniff email` shares one reader budget across SMTP, IMAP and POP3 and both TCP directions. Configure `email.reader.max_sessions` (default `1000`), `email.reader.max_bytes` (default `67108864`) and `email.reader.max_session_bytes` (default `8388608`); the exact environment variables `LIPPYCAT_EMAIL_READER_MAX_SESSIONS`, `LIPPYCAT_EMAIL_READER_MAX_BYTES` and `LIPPYCAT_EMAIL_READER_MAX_SESSION_BYTES` override configuration. Values must be positive decimal integers; malformed values fail before capture or output creation. Byte limits account for owned reader/parser backing and descriptors, rather than process RSS. Admission or parser refusal aborts the affected analysis generation without evicting another session. Shutdown debug statistics report retained and peak bytes and separate refusal counts; these are analysis attempts, not packet or event delivery losses.

Standalone mail reassembly separates source, capture epoch, input file, encapsulation and capture-policy generations. Retention uses the observation clock while original capture timestamps remain intact. Replay records without a known observation high-water are refused for analysis and counted in `assembly_context_refusals`; independent raw PCAP output remains available. Native assembler pages retain their separate page limits. The reader budget does not replace those limits or bound legacy tracker APIs and every downstream consumer.

Mail reassembly page capacity and saved source-context backing consume the same session and aggregate byte allowances as native readers or retained originals. The allowance is shared across SMTP, POP3 and IMAP, both directions and all sessions of one owner. Page storage is reserved before copying; a saved context is charged once while any page retains it, and bytes return after consumption, integrity refusal or joined shutdown. Reassembly page-count limits still apply. The byte limit can therefore refuse queued or read-ahead data even when captured-original bytes alone would fit; raw PCAP output and independent selection keep their existing rules. These are logical active-retention bounds, not Go heap or RSS measurements.

Routine email startup diagnostics summarize content filters without logging sender, recipient, subject, mailbox, command or keyword selector text. Deliberately requested protocol stdout/JSON and structured `smtp.log` metadata retain their documented fields.

## Email Metadata Fields {#email-metadata-fields}

Native hunter and tap SMTP reader queues, copied chunks and retained sequence-range arrays reserve the existing content, session and aggregate byte allowances before allocation. A blocked pipe write or a parser checkpoint that retains part of a chunk keeps its backing charged until the last reference is released. Even the fixed queue cost can refuse admission under a small budget; the first abort remains visible. Native POP3 and IMAP retain pending semantic evidence after an independently IP-selected original is published, until all pending metadata dependencies release it. Evidence outside unambiguous TCP serial ordering aborts the affected generation. These guarantees do not account for every allocation in every parser.

Dedicated `tap email` uses the native SMTP/POP3/IMAP packet-selection path, with completed local fields and opt-in bounded previews in every protocol mode. Its `tap.email.*` settings are separate from local sniff settings. Whole originals retain their capture order and current selecting authority across asynchronous completion; EOF drains pending work and each replay pass starts fresh. Canonical email events and file analysis remain SMTP-only. See [tap email](../part3-distributed/tap.md#email-tap-email) for plaintext defaults, supported IMAP literals and commands, and mode-specific preview bounds. These tap capabilities do not change sniff or watch behavior.

| Field            | Description                    | JSON Path                    |
| ---------------- | ------------------------------ | ---------------------------- |
| Protocol         | SMTP, IMAP, or POP3            | `.EmailData.Protocol`        |
| MAIL FROM        | Sender address                 | `.EmailData.MailFrom`        |
| RCPT TO          | Recipient addresses            | `.EmailData.RcptTo`          |
| Subject          | Message subject                | `.EmailData.Subject`         |
| Command          | Current SMTP/IMAP/POP3 command | `.EmailData.Command`         |
| Response Code    | Server response code           | `.EmailData.ResponseCode`    |
| STARTTLS Offered | Server supports STARTTLS       | `.EmailData.STARTTLSOffered` |
| Auth Method      | Authentication type used       | `.EmailData.AuthMethod`      |
| Session ID       | Correlation identifier         | `.EmailData.SessionID`       |

## IMAP and POP3 {#imap-and-pop3}

IMAP and POP3 capture tracks mailbox operations:

For IMAP only:

<!-- i18n:skip -->

```bash
sudo lc sniff email -i eth0 --protocol imap
```

For custom ports:

<!-- i18n:skip -->

```bash
sudo lc sniff email -i eth0 --imap-port "143,993" --pop3-port "110,995"
```

IMAP-specific fields include the command tag, selected mailbox, message UIDs, and flags. POP3 fields include message numbers and sizes.

## Common Email Investigations {#common-email-investigations}

**Detect unencrypted SMTP sessions:**

<!-- i18n:skip -->

```bash
sudo lc sniff email -i eth0 --protocol smtp 2>/dev/null | \
  jq -r 'select(.EmailData.Command == "EHLO" and
    .EmailData.STARTTLSOffered == false) |
    [.Timestamp, .SrcIP, .DstIP, "No STARTTLS"] | @tsv'
```

**Monitor authentication attempts:**

<!-- i18n:skip -->

```bash
sudo lc sniff email -i eth0 2>/dev/null | \
  jq -r 'select(.EmailData.AuthMethod != null and .EmailData.AuthMethod != "") |
    [.Timestamp, .SrcIP, .EmailData.Protocol, .EmailData.AuthMethod,
     .EmailData.AuthUser] | @tsv'
```

**Track mail flow:**

<!-- i18n:skip -->

```bash
sudo lc sniff email -i eth0 --protocol smtp 2>/dev/null | \
  jq -r 'select(.EmailData.Command == "MAIL" or .EmailData.Command == "RCPT") |
    [.Timestamp, .EmailData.MailFrom // "", (.EmailData.RcptTo | join(","))] |
    @tsv'
```
