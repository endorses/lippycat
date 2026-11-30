# RADIUS capture and tap POI operations {#radius-capture-and-tap-poi-operations}

`lc sniff radius`, `lc hunt radius`, and `lc tap radius` share UDP decoding,
exact ordinary predicates, capture profiles, and bounded request association.
Ordinary capture requires neither an LI build nor an activated X1 task.
`lc process` remains protocol-neutral; use existing `lc watch live`, `watch file`,
and `watch remote` commands to view RADIUS metadata.

Local tap and directly authenticated hunt/process RADIUS paths have passed
synthetic release verification, including filter snapshots, reconnect scope
isolation, ordinary outputs and decoded X2 parity. Upgrade both hunter and
processor for authoritative filter snapshots. Relays preserve ordinary traffic
but do not convey capture-origin authority for X2. Production known-line
verification and receiving-MDF acceptance remain pending; repository fixtures
are synthetic.

## Capture topology and supported scope {#capture-topology-and-supported-scope}

Mirror the visible BRAS/BNG-to-AAA UDP link into a dedicated POI interface, as shown in {{#figure fig-radius-tap-poi}}:

<!-- i18n:skip -->

<figure id="fig-radius-tap-poi">

<!-- i18n:skip -->

```mermaid
flowchart TB
    BNG["BRAS/BNG"] <--> RADIUS["UDP RADIUS link"] <--> AAA["AAA server"]
    RADIUS -->|"mirror"| POI["Dedicated tap POI"]
    POI -->|"X2/TLS"| MDF["MDF"]
    ADMF["ADMF"] -->|"X1/mTLS"| POI
```

<figcaption>RADIUS capture and lawful interception tap topology.</figcaption>

<!-- i18n:skip -->

</figure>

Observe both request and response directions on the same isolated capture feed.
Defaults include UDP 1812 and 1813; configured ports add to these defaults.
IPv4 and IPv6 Access-Request (1), Access-Accept (2), Access-Reject (3),
Accounting-Request (4), Accounting-Response (5), and Access-Challenge (11) are
supported. TCP, RadSec/TLS, DTLS, encrypted inner traffic, CoA, Disconnect, and
other message codes are unsupported. No shared secret is accepted or needed.
Every IPv4 fragment and IPv6 Fragment header, including atomic fragments, is
excluded from RADIUS analysis and attribution. Generic packet outputs may retain
fragments if their capture BPF admits them; port-only BPF cannot promise that.

For hunt and tap, explicit local BPF restrictions and remote BPF policy also constrain RADIUS capture; the RADIUS service-port predicate does not bypass either restriction. Include both request and response directions and every service port needed for transaction correlation in those restrictions. A BPF match controls capture admission and never establishes subscriber identity or grants application selection.

Operator scope and profile revision describe an administrator-established
uniqueness boundary. Interface names, IP endpoints, NAS attributes and BPF filters
do not prove operator isolation. A proxy feed must be isolated to that boundary;
reject line targeting on a mixed feed whose concrete line values are not unique.
Transport client/server endpoints remain separate from packet-carried NAS fields.
Capture restart/reopen begins a fresh epoch; old evidence cannot cross that gap.

Response association is observational, not authenticator verification. Without a
secret, neither Response Authenticator nor the eight-bit Identifier proves
ownership. Unique inheritance requires one compatible observed request in the
same capture scope and tuple. Competing requests, expired state and capacity loss
suppress inheritance. A challenge does not authorize the next exchange, and
authentication does not authorize later identity-free accounting. Responses seen
before their requests are not buffered or retrospectively authorized.

## Distributed trust and filter synchronization {#distributed-trust-and-filter-synchronization}

For RADIUS X2, connect the hunter directly using mutual TLS. Its verified client
certificate SAN must match its hunter ID; that ID must also match the observation
origin. Server-only TLS and insecure transport support ordinary capture but do
not authorize X2. Upstream processors preserve original bytes, capture scope and
attribution evidence, but a relay certificate proves only the relay identity.
Deliver X2 at the directly connected POI; relay-origin authorization is not part
of this release.

Upgraded hunters request an authoritative filter snapshot when subscribing.
The processor captures current policy and attaches the update stream atomically;
the hunter replaces its entire registration policy before applying later live
updates. Empty snapshots remove deleted filters. A missed update caused by a full
queue closes that subscription so reconnect can obtain current policy.

Legacy peers retain their existing update protocol. An upgraded hunter treats
legacy ADD updates as replacements, but an old processor cannot communicate
registration-gap deletions as an authoritative snapshot. Upgrade both endpoints
for distributed RADIUS release guarantees; older peers without RADIUS capability
cannot receive RADIUS filters. Legacy raw packets remain available to ordinary
outputs and cannot authorize X2 without validated current evidence.

Request association remains local to one hunter, interface and capture epoch.
Recreating capture/forwarding state starts a new epoch, while already queued
observations retain their original scope. A request lost in transport can still
have a response authorized from unique capture-side evidence, subject to current
processor task admission; a request never observed at capture cannot.

## Ordinary capture {#ordinary-capture}

Decode an offline recording; no LI build or task is required:

<!-- i18n:skip -->

```bash
lc sniff radius -r radius.pcap --format text
```

Observe an exact complete User-Name, including realm and case:

<!-- i18n:skip -->

```bash
sudo lc sniff radius -i mirror0 --radius-username 'alice@example.test'
```

Capture additional service ports and write the optional observation stream:

<!-- i18n:skip -->

```bash
sudo lc tap radius -i mirror0 --insecure --radius-port 1645,1646 \
  --log-dir ./logs --log-streams radius
```

Use ordinary distributed capture; X2 additionally requires authenticated origin:

<!-- i18n:skip -->

```bash
sudo lc hunt radius -i mirror0 --processor processor.example:55555 \
  --tls-ca ca.crt --radius-username 'alice@example.test'
```

Ordinary predicates are conjunctive: all supplied username, MAC, AVP and resolved
line criteria must match the same fully validated message, or the complete
request predicate must remain current for a uniquely associated response.
This conjunction belongs to the ordinary command policy. On tap and hunt,
independently configured dynamic filter/task groups can also select traffic;
selection is the union of complete matching groups. A dynamic group can therefore
forward traffic outside the ordinary command predicate. Groups never combine
partial criteria, and ordinary matches do not authorize LI.

Different packets never contribute partial criteria. Repeated attributes can
satisfy separate criteria without concatenation. Username matching is exact,
case-sensitive UTF-8 byte matching: no trimming, wildcard, realm stripping or
Unicode normalization. Text targets require 1–253 UTF-8 bytes.

For `sniff radius`, structured logs run after ordinary selection and share the
same capture observation, scope and association as CLI/packet outputs. Rejected
ordinary matches produce no structured records; competitors still reach the
correlator before selection, and validation is counted only once.

PCAP writing, upstream forwarding, watch subscribers, virtual-interface output,
structured logs and LI delivery keep their own enablement and queues. Enabling
X2 does not enable packet files or logs; enabling `--log-dir` does not authorize
LI. RADIUS does not use VoIP per-call files. Routine text, JSON and logs redact
credentials, authenticators and unallowlisted attributes; explicit PCAP and X2
outputs retain original validated bytes according to their output contracts.

## Shared flags and configuration {#shared-flags-and-configuration}

All three protocol commands use the same `radius.*` YAML keys. Environment names
are `LIPPYCAT_RADIUS_` followed by the uppercase key. Flags override environment,
which overrides YAML, which overrides defaults. For example,
`--radius-transaction-timeout 20s`, `radius.transaction_timeout: 20s` and
`LIPPYCAT_RADIUS_TRANSACTION_TIMEOUT=20s` select the same setting.

Explicit empty values, including environment values, fail validation. Supplied
selectors and scope values require nonempty strings. Additional ports accept
comma-separated decimal values or a YAML list of integers or decimal strings.
Durations require a positive value with units, such as `20s`. YAML nulls and
fractional ports fail validation.

| Flag                            | YAML key below `radius` | Default / accepted value                                                  |
| ------------------------------- | ----------------------- | ------------------------------------------------------------------------- |
| `--radius-port`                 | `ports`                 | Additional UDP ports, 1–65535; 1812/1813 always included                  |
| `--radius-username`             | `username`              | Empty; exact complete User-Name                                           |
| `--radius-mac`                  | `mac`                   | Empty; six uppercase hyphen-separated octets                              |
| `--radius-attribute`            | `attribute`             | Repeatable complete hex AVP                                               |
| `--radius-mac-profile`          | `mac_profile`           | Empty; explicitly select `calling-station-id-uppercase-hyphen-v1` for MAC |
| `--radius-line-profile`         | `line_profile`          | Empty; `nas-port-id` or `agent-circuit-id`                                |
| `--radius-line-id`              | `line_id`               | Empty; concrete attribute value, never an inventory key                   |
| `--radius-operator-scope`       | `operator_scope`        | `local`; explicit deployment boundary required for scoped targeting       |
| `--radius-profile-revision`     | `profile_revision`      | `unconfigured`; explicit revision required with scoped targeting          |
| `--radius-protocol-scope`       | `protocol_scope`        | `auth-accounting-udp`, the only supported scope                           |
| `--radius-transaction-timeout`  | `transaction_timeout`   | `30s`; 1–300 seconds from first request                                   |
| `--radius-quiet-guard`          | `quiet_guard`           | `30s`; cannot be shorter than request lifetime                            |
| `--radius-cleanup-interval`     | `cleanup_interval`      | `1s`; expiry is also checked synchronously                                |
| `--radius-max-candidates`       | `max_candidates`        | 65536; 1–1048576 request instances                                        |
| `--radius-max-per-key`          | `max_per_key`           | 4; 1–16 candidates per tuple                                              |
| `--radius-max-suppression-keys` | `max_suppression_keys`  | 65536; 1–1048576 guard keys                                               |
| `--radius-candidate-bytes`      | `candidate_bytes`       | 67108864; 1–1024 MiB, supplied in bytes                                   |
| `--radius-total-bytes`          | `total_bytes`           | 100663296; 2–2048 MiB, greater than candidate budget                      |

Invalid ranges and incompatible profile/target combinations fail configuration;
limits are not silently clamped. Retransmissions do not extend the request
lifetime. Capacity losses retain quiet guards; if necessary guard state cannot
fit, inheritance stops for every affected clock until that clock completes a
full quiet period. Direct matching and independently selected outputs remain
available.

RADIUS capture association keeps separate clocks and ingress epochs for live
traffic and local replay. Candidate, suppression and byte limits remain shared.
Known zero and pre-year-one capture times stay exact locally. Untimed records,
absent wire timestamps and backward native observations cannot seed or inherit a
timed request; competing observations fence ambiguous ownership. Direct matching
remains available. Source high-water progress ages replay without wall-time
cleanup. Final local replay progress applies after accepted batches drain, then
only replay state is retired. Live epoch replacement resets its counters and
state while preserving replay; an epoch allocation failure disables only the
affected domain. Counter logs identify `clock_domain` and epoch; snapshot
counters sum current domain epochs and shared gauges appear once. Authorization
expiry and current predicate checks remain independent.

Local RADIUS capture uses the same elapsed-time clock as the live capture source. A response can inherit request attribution only before the transaction deadline. The reported first-seen time still comes from the original request packet.

RADIUS request-first-seen has its own checked wire timestamp. An in-range
response timestamp cannot make an out-of-range request timestamp representable.
Native analysis preserves those exact values; packet transport rejects
unsupported request times, including Unix epoch zero because the existing wire
field uses zero for unavailable time. No timestamp is wrapped or substituted.

<!-- i18n:skip -->

```yaml
radius:
  ports: [1645, 1646]
  protocol_scope: auth-accounting-udp
  username: alice@example.test
  mac_profile: calling-station-id-uppercase-hyphen-v1
  mac: 02-00-00-00-00-01
  line_profile: nas-port-id
  line_id: line-a
  operator_scope: operator-a/nas-a
  profile_revision: v1
  transaction_timeout: 30s
  quiet_guard: 30s
  max_candidates: 65536
  max_per_key: 4
  candidate_bytes: 67108864
  total_bytes: 100663296
```

## NatParas, line mappings, and X1 targets {#natparas-line-mappings-and-x1-targets}

NatParas administrative values must be resolved before X1 provisioning. lippycat
does not query subscriber inventory or infer account-to-line relationships.

| Administrative input                                 | X1 criterion                                  | Example                                              |
| ---------------------------------------------------- | --------------------------------------------- | ---------------------------------------------------- |
| `userName` that is a valid, already-NFC NAI          | `nai`                                         | `alice@example.test`                                 |
| Other `userName`, including opaque bytes             | `radiusAttribute` with User-Name AVP (type 1) | `0114616C696365406578616D706C652E74657374`           |
| `lineID` resolved to NAS-Port-Id                     | `radiusAttribute` with type 87 AVP            | `57086C696E652D61` (`line-a`)                        |
| `lineID` resolved to Agent-Circuit-Id                | `radiusAttribute` with vendor 3561/type 1 VSA | `1A1100000DE9010B636972637569742D61` (`circuit-a`)   |
| Subscriber MAC under the selected capture convention | `macAddress`                                  | X1 `02:00:00:00:00:01`; captured `02-00-00-00-00-01` |

`nas-port-id` and `agent-circuit-id` select alternative concrete attributes; they
are not an automatic OR. `--radius-line-id line-a` with `nas-port-id` creates the
complete type-87 predicate within the explicitly supplied scope/revision.
Upstream inventory must supply a concrete value and its uniqueness boundary.
The same `line-a` can exist in two operators, so it cannot be treated as globally
unique. Production enablement requires operator records for the emitting NAS,
exact value bytes, MAC convention and scope, verified against a non-sensitive
known-line capture. Repository operator-a/operator-b fixtures intentionally reuse
line values and do not establish a production mapping agreement.

Complete AVPs include type and length octets. Hex accepts either case with only
leading/trailing XML whitespace, and serializes in uppercase. User-Name and
NAS-Port-Id targets contain 1–253 value bytes. Agent-Circuit-Id targets contain
1–63 bytes and exactly one vendor sub-attribute; vendor ID is `00000DE9`.
Reject wrong lengths, internal whitespace, `0x`, separators, empty values,
concatenated AVPs, extra target VSA sub-attributes, other vendors/types, unresolved
line profiles, and missing scope. Captured repeated/grouped valid attributes
remain independently matchable; target encoding does not rewrite packet bytes.

MAC capture interpretation uses only attribute 31, Calling-Station-Id, in the
explicit uppercase hyphen convention. Lowercase, colon, dotted, suffix-decorated
or padded captured values yield no MAC identity. Ethernet and NAS addresses are
never subscriber-MAC fallbacks. X1 NAI does not match SIP; SIP needs `sipUri`.
All task criteria are ANDed within one task and scope; mixed RADIUS/SIP/IP,
OR/negated and unsupported NAS-scope criteria are rejected as a whole.

See the [identity contract](https://github.com/endorses/lippycat/blob/main/docs/design/radius-identity-contract.md) for exact binary
rules and the [LI deployment guide](https://github.com/endorses/lippycat/blob/main/docs/LI_INTEGRATION.md#radius-x1-authorization-and-nai-migration)
for activation, modification, restart and current-generation admission behavior.

## Tap POI and MDF setup {#tap-poi-and-mdf-setup}

Build with `make tap-li` or `make build-li` for X1/X2 flags. Ordinary RADIUS
commands remain available in non-LI builds. Configure a dedicated capture scope,
mutual TLS for X1 and MDF delivery, a stable unique ProcessorID, and durable LI
state before provisioning an X2Only task and an explicitly X2-enabled destination.
The MDF endpoint is provisioned through X1 destination administration; it is not
an ordinary capture target.

The LI-only bindings are shared by `tap` and `process`:

| Flag                                 | YAML key                           | Default                                                     |
| ------------------------------------ | ---------------------------------- | ----------------------------------------------------------- |
| `--li-radius-operator-scope`         | `li.radius.operator_scope`         | Empty; explicit scope required for RADIUS tasks             |
| `--li-radius-profile-revision`       | `li.radius.profile_revision`       | Empty; explicit revision required                           |
| `--li-radius-origin-node`            | `li.radius.origin_node`            | Empty; optional origin restriction                          |
| `--li-radius-source`                 | `li.radius.source`                 | Empty; optional interface/source restriction                |
| `--li-radius-mac-profile`            | `li.radius.mac_profile`            | Empty; explicit supported profile required for MAC targets  |
| `--li-radius-transaction-timeout`    | `li.radius.transaction_timeout`    | `30s`; 1s–5m, must match capture lifetime                   |
| `--li-radius-correlation-state-file` | `li.radius.correlation_state_file` | Empty; uses the allocator path pinned in encrypted LI state |

These keys use `LIPPYCAT_LI_RADIUS_*` environment variables, such as
`LIPPYCAT_LI_RADIUS_OPERATOR_SCOPE`. Capture `radius.operator_scope` and
`radius.profile_revision` must match the explicit LI deployment binding.
Configure the LI MAC profile for X1 MAC targets; the ordinary profile does not
implicitly activate LI. The parent directory of durable state must already exist.
Provision independent filter and administrative-state keys, then initialize or
migrate both encrypted snapshots before starting the node; see the
[LI storage setup](https://github.com/endorses/lippycat/blob/main/docs/LI_INTEGRATION.md#encrypted-managed-storage).
Administrative initialization pins its path plus `.radius-correlation`; migration
preserves the original allocator path. A custom runtime allocator path must match
that pin. Moving the administrative snapshot does not reset or move the separate
unencrypted allocator.
`--li-radius-transaction-timeout` must equal `--radius-transaction-timeout` on
`tap radius`; processor deployments must configure the same lifetime as their
hunter capture deployment. A mismatch on local tap rejects startup.

<!-- i18n:skip -->

```bash
sudo lc tap radius -i mirror0 --id poi-a \
  --tls-cert server.crt --tls-key server.key --tls-ca capture-ca.crt \
  --radius-operator-scope operator-a/nas-a --radius-profile-revision v1 \
  --li-enabled --filter-file /var/lib/lippycat/poi-a-filters.enc \
  --filter-store-key-id filters-1 --filter-store-key-file /etc/lippycat/filters.key \
  --li-state-file /var/lib/lippycat/poi-a-li.enc \
  --li-state-key-id state-1 --li-state-key-file /etc/lippycat/li-state.key \
  --li-radius-operator-scope operator-a/nas-a --li-radius-profile-revision v1 \
  --li-radius-origin-node poi-a-local --li-radius-source mirror0 \
  --li-radius-mac-profile calling-station-id-uppercase-hyphen-v1 \
  --li-x1-listen :8443 \
  --li-x1-tls-cert x1.crt --li-x1-tls-key x1.key --li-x1-tls-ca admf-ca.crt \
  --li-delivery-tls-cert delivery.crt --li-delivery-tls-key delivery.key \
  --li-delivery-tls-ca mdf-ca.crt
```

The local tap capture origin is the processor ID plus `-local`, so this example
binds origin `poi-a-local`. The X2 NFID/IPID identity remains `poi-a`.

This starts the configured POI; provision the scoped target and X2 destination
through X1 before delivery can occur. Existing `--log-dir`, PCAP and virtual
interface options can be enabled independently. RADIUS X3 and combined X2/X3
requests are rejected. The correlation map remains bounded at 65,536 entries and
16 MiB; allocation failure rejects X2 rather than minting inconsistent IDs.

The raw X2 payload uses format 11 and exactly the declared RADIUS message,
excluding Ethernet/IP/UDP and trailing padding. Payload Direction is Unknown.
The eight-byte nonzero Correlation ID represents an observed exchange, not a
subscriber session or the RADIUS Identifier. Retransmissions and uniquely
associated responses reuse it within retained request lifetime; direct orphan
matches receive observation-scoped IDs. Each captured matching datagram may be
delivered, including mirror duplicates. No durable exactly-once promise is made.

Receiving-MDF agreement must cover format 11, Unknown direction, exchange lifetime,
eight-byte correlation, duplicates and orphan handling. Synthetic receiver tests
are local evidence; external interoperability and operator acceptance are pending.
Use separate ProcessorIDs for independent encoders, preserve correlation storage
across restart, and change identity if storage is reset. Storage/encoding failure
suppresses X2 while ordinary outputs continue. See
[raw RADIUS X2 delivery](https://github.com/endorses/lippycat/blob/main/docs/LI_INTEGRATION.md#raw-radius-x2-delivery) for state ownership
and [the observation contract](https://github.com/endorses/lippycat/blob/main/docs/design/radius-observation-contract.md) for association.

## Operational counters {#operational-counters}

Structured INFO messages expose bounded counter snapshots. `RADIUS capture
counters` is owned by the capture runtime per epoch; it is emitted on first
traffic, approximately minutely while traffic continues, and at shutdown or an
epoch boundary. Downstream byte revalidation does not increment origin counters.

| Fields                                                                         | Owner and unit                                                                                                                    |
| ------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------- |
| `valid`, `malformed`, `fragmented`, `unsupported`                              | Ingress: attempted observations, one validation outcome per attempt                                                               |
| `requests`, `matched_requests`                                                 | Capture correlator/matcher: request observations, including retransmissions; matched counts complete direct ordinary/task matches |
| `correlated_responses`, `unmatched_responses`, `ambiguous_responses`           | Correlator: response observations classified unique, missing, or ambiguous                                                        |
| `expired_responses`, `incompatible_responses`, `capacity_suppressed_responses` | Correlator: response observations rejected from unique inheritance for the named reason                                           |
| `stale_references`                                                             | Correlator: inherited owner references rejected as no longer current                                                              |
| `state_exhaustion`                                                             | Correlator: state-loss events, not packet counts                                                                                  |

`RADIUS X2 counters` is owned by the authoritative processor for its lifetime.
`stale_generations` counts callback-generation lease failures; `allocation_errors`
and `encoding_errors` count failed allocation/encoding attempts. `encoded` counts
encoded PDUs; `queue_accepted` and `queue_errors` count X2 queue submission
outcomes; `skipped` counts products not submitted. A queue acceptance is not proof
of TLS delivery. The shared LI delivery statistics own destination delivery,
retry and failure attempts across protocols; do not interpret them as
RADIUS-only packet totals or sum them with capture observations. The LI manager
separately reports `radius_stale_references` in its shutdown statistics, counting
rejected task-owner references at admission. See
[LI delivery monitoring](https://github.com/endorses/lippycat/blob/main/docs/LI_INTEGRATION.md) for the existing delivery statistics.

A growing malformed count means attempted input failed structural validation;
ambiguous/expired/capacity-suppressed responses have no inherited owner. Increasing
state exhaustion indicates incomplete association despite continued direct
matching. Stale rejection after task changes is expected to remove obsolete
ownership. Output queue drops measure sink loss independently from decoder and
association health. Counters do not expose account, line or task IDs as labels.
