# Failover and Reliable Delivery {#failover-and-reliable-delivery}

Ordered processor lists let edge hunters switch between available processors, including relay processors forwarding to a common central processor. LI is optional. A common upstream can keep analysis in one place; independent processors keep separate analysis state and output files.

## Select Routes {#select-routes}

Use `--processors` instead of `--processor` for ordered alternatives. One connection is active. Each setup attempt is bounded by `--processor-attempt-timeout` (default `10s`); `--processor-reconnect-attempts` defaults to `1`, and `0` advances immediately. Failed endpoints have independent capped backoff with jitter. A working backup stays active without automatic failback.

<!-- i18n:skip -->

```yaml
hunter:
  processors:
    - address: 192.0.2.10:55555
      tls_server_name: relay-a.example.com
    - relay-b.example.com:55555
  failover:
    attempt_timeout: 10s
    reconnect_attempts: 1
    retry_initial: 1s
    retry_max: 60s
```

An explicit CLI selector replaces configured scalar or list selectors. Conflicting selectors at the same priority are rejected. Endpoint objects accept only `address` and optional `tls_server_name`; credentials remain in the role's TLS configuration. Tap and processor use `tap.processors` and `processor.processors` for external upstreams. Tap capture and local outputs continue during an upstream outage.

The hunter reports a failover when it connects successfully to a different processor. Reconnecting to the same endpoint leaves the count unchanged. The count covers the current connection manager. If it overflows, the TUI shows a lower bound. Reports from older hunters display the count with unknown overflow status.

## Authenticate Relay Origins {#authenticate-relay-origins}

Raw packet relays forward to a common central processor. Mutual TLS authenticates each immediate peer; `relay_origins` explicitly delegates the original hunters that each relay may carry. Registration or topology visibility alone grants no delegation. Original source/session, capture epoch, timestamps and interface metadata remain separate from relay identity.

<!-- i18n:skip -->

```yaml
processor:
  relay_origins:
    relay-a: [edge-a, edge-b]
    relay-b: [edge-a, edge-b]
```

With an empty `processor.relay_origins` map, registered event relays can forward ordinary events from other sources. Once the map has entries, a relay may forward its own events and events from the origins listed for it. Several relays may carry the same source and producer session concurrently. `ReportEventLosses` requires explicit delegation for another source. Authenticated raw packet relays require explicit delegation for each packet origin.

Raw relay v1 requires an authenticated open and readiness ACK. A refusal never falls back to legacy admission. Older upstreams retain the warned legacy best-effort path, which may reject relayed origins. Upgrade receivers and relays before sources rely on multi-origin handover or reliable raw v1 receipts.

With packet stream registration version 1, a hunter or relay sends a payload-free opening request on each packet stream. The receiver checks the registration and confirms it before the sender forwards captured packets. This applies to live capture, file replay and reliable delivery. A relay uses its own registration on each hop. After re-registration, an opening request carrying the old generation receives `Aborted`. Version 0 cannot distinguish a delayed opening request from a new one with the same peer identity.

For [best-effort live VoIP fragments](hunt.md#preserve-live-ip-fragments), configure upstream endpoints with `processor.processors` or `tap.processors` and select `--forward-mode packets`. Use verified mutual TLS on each hop. At each receiver of relayed traffic, list the original hunter ID under the immediate relay ID in `processor.relay_origins` or `tap.relay_origins`. The route checks this delegation, the original-packet view and compatible live fragment readiness before the hunter starts capture. Each hop verifies reconstruction. Relays forward the original records intact. The terminal processor owns analysis and PCAP output for the whole stream. Stream acknowledgments report best-effort acceptance and flow control.

The live profile uses a separate stream per origin, with readiness independent of ordinary relay traffic. Each processor admits one active best-effort live fragment stream per origin across its direct and relayed connections. It uses `processor.max_hunters` or `tap.max_hunters` as the limit for those streams, with a default of 100 when the setting is zero.

For finite best-effort file replay, configure each processor relay's upstream endpoints under `processor.processors` and select `--forward-mode packets`. Use verified mutual TLS on each hop. At each receiver of relayed traffic, list the original hunter ID under the immediate relay ID in `processor.relay_origins`, as in the example above. Each hop must confirm versioned packet registration, original packet views, exact file provenance and the requested fragment profile before the hunter sends file packets. The terminal processor owns analysis and configured PCAP output. See [finite VoIP packet replay](hunt.md#ordered-file-input).

## Share Signed Filter Policy {#share-signed-filter-policy}

The default `filter_policy.mode: processor` accepts each selected processor's policy. Optional `mode: shared` pins a domain, authority and signing certificate. Full signed snapshots preserve `shared/<domain>/<id>` identifiers and hunter targeting. Monotonic persisted revisions reject stale or conflicting restoration; an empty snapshot deletes the owned policy. Local operator filters remain separate and cannot overwrite the protected namespace.

In processor-managed mode, the hunter and processor negotiate the direct filter subscription when the hunter registers. With version 1, re-registering the same hunter ID retires the old subscription. A delayed request from the earlier registration cannot disconnect the current subscriber. The hunter checks the processor’s confirmation before applying filters from the stream. Older peers use version 0 and cannot distinguish two delayed requests for the same hunter ID.

The processor lists applicable filters by ID in its registration and initial subscription snapshots. An ordinary application policy can arrive again with identical definitions in a different order. The hunter continues finite replay without reinstalling that policy. Live capture preserves the order of BPF terms when comparing policies.

In hunter and tap file replay, each managed BPF rule evaluates the original frame independently. The frame must pass the local capture filter and at least one enabled managed BPF rule when that family is present. A VLAN decoder in one rule cannot change how another rule reads the frame. Within one operator-authored expression, libpcap retains its usual decoding order.

On named Linux Ethernet and loopback interfaces, live hunter and tap install the capture filter in the kernel before enabling reception. Local restrictions and transport exclusions must all pass. With managed BPF alternatives, at least one must match the same original frame. An expression written as one rule keeps its own libpcap decoding order. With eBPF media admission enabled, the kernel must also be able to enforce the capture predicate and RTP admission in one program. Unsupported combinations, unsupported framing and filtered capture on the Linux `any` device fail before reception.

The authority publishes complete snapshots through `FilterPolicyService.PublishSnapshot` and configures all candidate `replicas`, including cold backups with no connected hunter. Shared-policy RPCs require mutual TLS; publication additionally requires the pinned authority's verified client key and applicable administrative authorization. An arbitrary transport-trusted client cannot mint policy. Signing keys stay on the authority.

<!-- i18n:skip -->

```yaml
hunter:
  filter_policy:
    mode: shared
    owner: shared
    domain: capture
    authority: central-policy
    trusted_cert: /etc/lippycat/policy-authority.pem
    state_file: /var/lib/lippycat/hunter-policy/policy.state
    startup: wait
```

`startup: wait` requires an installed signed snapshot before capture. `cached` requires a verified stored snapshot; `local` explicitly permits local policy while waiting. Ordinary shared policy has no interception lease. BPF/application changes cross the existing capture and producer-session drain boundary. Committed policy that cannot be installed blocks processing until reconciliation; restart preserves the signed rollback watermark.

Generic policy state defaults to signed plaintext with private permissions. Encrypted state uses `storage_protection: encrypted` and `storage_keys` with `active` and optional `prior` key references. The LI owner requires encryption. Provision encrypted state offline from the same node configuration; runtime never recreates missing identity, snapshot or usage-ledger files.

<!-- i18n:skip -->

```bash
lc -c authority.yaml set policy-store --node processor
lc -c edge.yaml set policy-store --node hunter
```

## Retain Reliable Raw Packets {#retain-reliable-raw-packets}

Raw packets default to best effort. Enable `--packet-delivery-profile reliable` for recoverable immutable batches; this requires packet mode without event fallback and verified mutual TLS. Receipt/spool options are rejected with best effort, and incompatible peers never cause a silent downgrade. Existing normalized-event spool contracts remain separate.

`--packet-ack-scope` defaults to `receiver` inside the reliable profile. Receiver custody currently requires a terminal receiver; a processor with an external upstream rejects it. Use `central` scope for relay processors feeding one central receiver. The source pins the logical destination and receipt-signing certificate and retains records until that destination signs committed coverage; transit acknowledgments cannot retire central-scope records.

Central scope supports [finite VoIP fragment replay](hunt.md#ordered-file-input) through relays that negotiate the physical group and recipe versions before input starts. Configure explicit `processor.relay_origins` delegation at each processor that receives from a relay. The terminal processor verifies the physical records and signs custody for the original hunter.

For [live VoIP fragments](hunt.md#preserve-live-ip-fragments), the same central destination and relay delegation apply. Each packet hop independently pins `live_fragment_originals_version: 1`. The terminal processor confirms the route with signed readiness and verifies reconstruction before accepting custody. The terminal owns custody and PCAP output. Relays forward the groups and terminal receipts. The terminal uses the same custody format as a directly connected receiver. If a hop cannot confirm the live version, queued groups stay in the hunter's spool under its configured retention limits.

<!-- i18n:skip -->

```yaml
hunter:
  hunter_id: edge-a
  processors: [relay-a:55555, relay-b:55555]
  forward_mode: packets
  packets:
    delivery_profile: reliable
    ack_scope: central
    destination_id: central-capture
    trusted_cert: /etc/lippycat/central-receipt.pem
    spool:
      dir: /var/lib/lippycat/edge-packets
      protection: private
      max_bytes: 33554432
      max_record_bytes: 4194304
      max_read_bytes: 16777216
      max_records: 4096
      max_loss_ranges: 4096
      max_age: 24h
      exhaustion_policy: drop_oldest
```

The terminal receiver configures `processor.packets.receiver` or `tap.packets.receiver`: enable custody, set matching `authority` and store `destination_id`, receipt `signing_cert`/`signing_key`, and explicit store protection and byte/record/session/loss-range bounds. It also needs normal mutual-TLS configuration and any relay delegation. All routes used by one source spool must reach its configured logical destination and trusted receipt authority.

Provision source and custody stores offline with matching identities and protection. The example limits are configurable bounds, not a contact-duration or throughput guarantee.

<!-- i18n:skip -->

```bash
lc set packet-spool --dir /var/lib/lippycat/edge-packets \
  --source-id edge-a --destination-id central-capture \
  --ack-scope central --protection private --max-bytes 33554432
lc set packet-custody --dir /var/lib/lippycat/central-custody \
  --destination-id central-capture --protection private --max-bytes 33554432
```

`private` stores plaintext with protected permissions. `encrypted` uses independently provisioned AES keys and explicit `--key-id`/`--key-file` initialization references. Runtime raw stores use `keys`; policy state uses `storage_keys`. Their shape is `active: {id, file}` with optional `prior` references. Policy, raw spool, custody, administrative state and LI journals require independent encryption material. The legacy destructive overflow buffer is not silently migrated or deleted.

Receivers commit payload, deduplication state and signed receipt coverage before acceptance. Duplicate ingress is suppressed before analysis, and accepted unfinished work is recovered after restart. A crash between an output side effect and its processing checkpoint can repeat that output: transport receipts do not promise exactly-once PCAP, hooks, logs or MDF delivery.

After a terminal receiver accepts a reliable raw packet `Open`, it holds the hunter or relay registration through each local custody write. Once that registration is replaced, the old stream can no longer commit records. If a batch was committed but its signed receipt did not reach the sender, the sender can reconnect and replay the same retained batch to obtain a receipt without admitting the packets twice.

Offline capture continues only while policy permits and retention has capacity. Byte, age, per-record, retrieval, record-count and exact loss-range limits remain enforced; `drop_oldest` and `drop_new` retain bounded durable loss coverage. Deduplication history and retired-session tombstones are finite and fail closed at capacity. Preserve original identities and evidence; migrate explicitly rather than deleting history or resetting keys.

After stream and policy readiness, reliable raw loss reports continue while ordinary packet data is paused or waiting for SLOW admission. New exact loss coverage is revisited during the wait; reporting it does not consume a data pacing admission or count as forwarded packets. Only a matching signed loss receipt retires that coverage. Pending payload keeps its original identity and remains retained until its own valid receipt or configured retention loss. Cancellation still ends the wait, and ordinary receipt timeouts remain in force. Normalized-event loss carriers use their separate ordered batch contract; this raw behavior does not let them skip retained event payload.

### Inspect Retained Custody {#inspect-retained-custody}

In `raw_packets`, optional `spool_state_reported` distinguishes a spool snapshot (`true`), a modern producer with no spool owner (`false`), and unknown legacy availability (absent). `durability_uncertain`, `cleanup_fault` or `closed` mark last-known gauges, not healthy storage or safe custody. Reading status does not expire records, commit changes or transfer ownership.

`last_sequence` and `acked_sequence` are sequence frontiers. `queued_records` counts retained batch records, `queued_bytes` reports retained bytes, and `pending_loss_ranges` counts ranges. These are not unique packet counts or rates. The compatibility `replayed` field counts packet products returned by successful delivery calls, including first delivery; it is not a retry or durable-ACK-transition counter.

Interpret `oldest_age_ns` only when `oldest_age_state` is `known`; a known age can be zero. `empty` means no retained records, `restored_unknown` means restored records lack a process-local elapsed-time anchor, and `unavailable` means age cannot be established. An absent or empty state from an older peer is unknown. Newly committed records use local elapsed time, so wall-clock jumps do not distort this age; persisted creation times and expiry rules are unchanged. Older clients see zero for unknown age and must be upgraded to display availability.

For a reliable hunter, `raw_packets.spool_losses` counts packet products discarded by its local spool because a record was too large, capacity was exhausted, retention expired or an operator purged records. The counters advance with the committed loss and survive restart and capture-epoch rotation. Compare values within the same `counter_epoch`. Each saturation flag marks its count as a lower bound. `raw_packets.dropped` counts lost batch records. `unmeasured_records` counts earlier lost records whose packet counts are unknown. The source omits `spool_losses` when durability is uncertain.

The first newly measured spool loss adds a field to the sender checkpoint. Earlier binaries with a strict checkpoint reader cannot reopen that store. To roll back after such a loss, keep the directory for a compatible binary, or use the newer binary to drain and retire it before initializing a fresh store.

### Delivery Attempts and Receipts {#delivery-attempts-and-receipts}

`raw_packets.delivery` is a process-local counter snapshot. A missing message or empty `epoch` is unavailable, not zero; a valid epoch makes zero counters meaningful. The random epoch belongs to the spool’s metrics object, survives reconnects and changes on hunter construction or restart, even when the restored producer/session identity is unchanged. History is not durably reconstructed: a restored batch’s first observed attempt is first in this epoch, not proof of first-ever delivery.

`batch_send_attempts` counts actual batch RPC send attempts, including failed sends; `packet_product_send_attempts` adds the number of packet products in those batches. Readiness messages, admission waits and rejection before the send boundary add no attempts. These units differ from original captured records and are not rates.

`repeat_batch_send_attempts` and `repeat_packet_product_send_attempts` count attempts matching the highest previously attempted batch sequence in this epoch. Lower sequences go to `unclassified_batch_send_attempts` and `unclassified_packet_product_send_attempts`: the bounded tracker does not guess their history or reject them. Oldest-first production normally reports zero unclassified attempts.

`acknowledged_batches` and `acknowledged_packet_products` advance only after a verified receipt produces a newly committed durable local ACK transition, including when the waiter was canceled or cleanup fails after commit. They count newly acknowledged batches and packet products, not receipts or attempts. No-op, duplicate, uncertain or uncommitted transitions add none. Counter and spool snapshots are serialized with ACK progress; reading status never acknowledges data.

`exact_duplicate_batch_receipts` and `exact_duplicate_loss_receipts` count only accepted byte-identical repeats of the most recent authenticated receipt cached on that stream. Older or unmatched receipts remain rejected, not counted as duplicates. `loss_send_attempts` counts loss-only RPC attempts; `acknowledged_loss_receipts` counts newly committed loss-coverage acknowledgements. Loss-only units remain separate from batch and packet-product counts.

All delivery counters saturate at their unsigned 64-bit maximum; `saturated` stays true after overflow, marking counts as lower bounds rather than allowing wraparound. A new metric epoch resets them. Compare snapshots only within the same epoch and producer/destination/receipt scope; do not sum repeated snapshots or infer unique packet loss.

## Protect Upstream Event Spools {#protect-upstream-event-spools}

The upstream event spool root is owned exclusively by one process. Its versioned `destination-access.json` checkpoint binds the logical receiver, pinned authority and destination-access state across all producer sessions, including after child spools retire. The root and hashed node directories must belong to the effective user and have protected permissions such as `0700` or `0750`. Stop its owner before changing permissions or upgrading; keep the original binding when reopening it.

The reserved `!destination-access-format/!owner/manifest.json` guard makes older routers refuse startup before opening producer spools. Do not edit or delete the guard or checkpoint. Missing authority files in an initialized root, or incomplete bootstrap, stop startup; preserve or quarantine the complete directory unchanged for explicit recovery. Legacy child metadata is checked without mutation before recovery, and any persisted child block is inherited by the shared destination owner before routes start.

Event spool checkpoints and journal metadata with duplicate or case-equivalent JSON field names are rejected before recovery changes files, including earlier storage versions. Such metadata cannot choose a different destination or turn a saved block into enabled access. Preserve the complete directory unchanged for explicit recovery; do not edit keys, remove access state or relabel retained work. Valid earlier formats and unique legacy extension fields retain their existing compatibility rules.

A destination block covers existing and new producer sessions: ordinary event admission and payload sending stop, while retained custody, valid receipts and bounded expiry/loss handling remain intact. Work admitted before the block may finish. Omitting settings or retiring a child spool does not clear a persisted block.

For `lc process` and `lc tap`, use `--event-destination-access enabled|blocked`. The configuration keys are `processor.events.destination_access` and `tap.events.destination_access`; the environment variables are `LIPPYCAT_PROCESSOR_EVENTS_DESTINATION_ACCESS` and `LIPPYCAT_TAP_EVENTS_DESTINATION_ACCESS`. Explicit use requires a configured event upstream, its logical destination and pinned authority, and a persistent event spool root; ineffective modes are rejected. The omitted default is `enabled`, which never clears a saved block.

An explicit `blocked` request takes effect before child routes start. An explicit `enabled` request can clear only the saved startup block, after verified TLS, the matching logical receiver and pinned authority, and an accepted event Open. This request applies once per router construction; it cannot automatically clear a later rejection or repeated block.

Only `Unauthenticated` or `PermissionDenied` returned by that same event stream after its destination headers and TLS binding have been verified cause a persisted block with the bounded reason `authentication_rejected` or `permission_denied`. The rejected channel is retired. Pre-header failures, status errors from other operations, network or TLS failures, and binding mismatches do not prove destination revocation.

Hunter event forwarding supports [Event destination access](hunt.md#event-destination-access). Reliable raw hunters support [Raw packet destination access](hunt.md#raw-packet-destination-access), including a fresh signed challenge before enabling a saved block. A signed readiness receipt alone cannot clear it. Blocked custody retains receipt and retention handling. For deliberate payload removal after stopping and joining the owner, use [offline spool purge](../part4-administration/cli-admin.md#offline-spool-purge). Processor/tap upstream roots require `lc rm event-spool --upstream-root`; partial failure leaves the shared destination blocked for retry.

## Apply Optional LI Authority {#apply-optional-li-authority}

LI-enabled central processors manage ADMF/MDF integration. Generic hunters can carry signed `owner: li` policy without an LI build, preserving original `li-` IDs. This profile requires verified mTLS, encrypted policy and raw stores, reliable raw packet delivery and a current signed finite capture policy. VoIP capture supports `signalling_policy: matched` or `none`; `all` is rejected because unselected signalling exceeds the capture grant. Processor media rules alone do not grant capture authority. Ordinary capture does not need an ADMF, MDF or interception lease.

Root-level `li.handover` configures `enabled`, positive `lease_duration`, `allow_offline` (default false), bounded `clock_uncertainty` and explicit `source_ids`. Signed grants bind authority incarnation, activation/filter revisions, source and validity. Offline capture, when explicitly allowed, remains bounded by the signed lease; contact loss, clock rollback or reboot cannot renew it. A disconnected source cannot receive immediate revocation.

Task `ImplicitDeactivationAllowed`, central activity/revocation checks, finalized-call boundaries and X3 admission-age limits remain authoritative. Earlier capture does not authorize delivery after task expiry, and central durable receipt is separate from MDF delivery.

## Store ownership and upgrades {#store-ownership-and-upgrades}

Give each raw-packet or event destination its own directory with one process owner. Stop and join the owner before backup or restore. Preserve the complete directory, journals, encryption usage ledgers, original IDs, certificate pins and key references together. Changing an endpoint does not relabel retained output. Do not edit or remove identity, access or version fields, or initialize over a store that failed to open.

A bound configuration refuses an unbound version-1 event backlog before mutation. Drain it with a matching older release and its original configuration, or retain/quarantine the complete directory; there is no trusted automatic migration. An empty version-1 event store may bind as version 2. Any destination-access mutation selects event storage version 3 permanently, including after re-enabling the destination.

Raw packet stores preserve their immutable initialization anchor. Hunter spool checkpoints start at version 1. Capture-epoch rotation requires version 2 or later, exact file provenance requires version 3 or later, and sender retirement requires version 4 or later. Processor custody starts at version 1. Exact file provenance requires version 2 or later, and session retirement requires version 3 or later.

Each profile that preserves original records requires a minimum on-disk checkpoint version.

| Preserved packet profile | Hunter spool minimum | Processor custody minimum |
| --- | ---: | ---: |
| File replay with IP fragment originals | 5 | 4 |
| Live capture with IP fragment originals | 6 | 5 |
| File replay with TCP SIP originals | 7 | 6 |
| Live capture with TCP SIP originals | 8 | 7 |
| File replay with fragmented TCP SIP originals | 9 | 8 |
| Live capture with fragmented TCP SIP originals | 10 | 9 |

Reliable routes negotiate the stored packet profile separately from the checkpoint version. A reopened hunter spool offers its stored profile even if the capture flag is omitted. Upgrade the terminal processor and applicable relays before enabling a new profile at the hunter. The terminal processor prepares its custody store before signing readiness. An incompatible route refuses the profile before batch data is sent.

Preparing a fragmented TCP SIP profile on the hunter for the first time requires a capture epoch with no assigned sequences or retirement request. Use a separate spool when the existing spool is already prepared for an incompatible profile. Preparing a profile can advance a checkpoint before any batch is delivered.

The destination-access extension persists across re-enabling the destination and rotating the capture epoch. The first committed spool loss with a measured packet-product count adds `LossProducts`. The extension has its own version and can be added without advancing the enclosing checkpoint version. An older strict reader can refuse a checkpoint with either extension even when it recognizes the enclosing version. Before rolling back, verify that the target release supports the committed checkpoint format and every extension present in the store.

## Observe and Recover {#observe-and-recover}

Monitor configured candidates, active/attempt endpoints and reasons separately from upstream identity, policy readiness, queue depth and receipt progress. Raw status includes profile, scope, destination/session, queued records/bytes, oldest age, acknowledged sequence, replay/duplicate/drop/late observations and policy revision. An absent upstream generation is not a healthy empty route; SLOW/PAUSE pressure alone is not route failure.

Restore initialized stores with their original destination, signing pin and encryption keys. Missing ledgers, corrupt ciphertext, signature mismatch or failed policy installation require explicit reconciliation. Live key resets and automatic store reinitialization are unsupported. Original timestamps survive replay, but bounded live analysis does not automatically reopen finalized calls/connections; finite storage cannot cover unlimited outages. TLS session-key recovery across handover is unsupported; reliable raw mode rejects HTTP keylog configuration. Ordinary raw TLS payload forwarding remains supported.
