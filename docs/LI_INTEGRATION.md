# ETSI Lawful Interception Integration Guide

This guide covers the deployment and operation of lippycat's ETSI X1/X2/X3 lawful interception interfaces.

## X1 version compatibility

lippycat declares ETSI TS 103 221-1 `v1.23.1`, matching the bundled
`TS_103_221_01.xsd` schema. It accepts the inclusive compatibility window from
`v1.13.1` through `v1.23.1` (with or without the lowercase `v` prefix).
Malformed revisions and revisions outside that window are rejected with an
explicit X1 request-syntax error.

The supported capability profile is a point of interception (POI): task-level
IRI policies govern SIP and RADIUS X2 generation. Mediation-level policy
references are rejected because their HI2/HI3 scope belongs to an MDF.
Policy provisioning uses the documented project-owned X1 generic-object adapter
`urn:lippycat:li:x1:iri-policy:1`; the ADMF must use the same adapter. See
[Selective IRI policies](LI_IRI_POLICIES.md) for schema provenance, evaluation,
configuration, object lifecycle, restart requirements, and limitations.
Confirm peer compatibility with this profile before cutover.

## X2/X3 encoding compatibility and migration

LI-enabled `process` and `tap` (including every tap protocol subcommand) accept
two independent encoding settings. Both are validated at startup and remain fixed
for the encoder instance. Unknown values fail startup; delivery failures do not
trigger format negotiation or an automatic fallback.

| CLI flag                              | Root-level YAML key                 | Values                      | Default     |
| ------------------------------------- | ----------------------------------- | --------------------------- | ----------- |
| `--li-delivery-timestamp-format`      | `li.delivery.timestamp_format`      | `legacy-12`, `etsi-8`       | `legacy-12` |
| `--li-delivery-matched-target-format` | `li.delivery.matched_target_format` | `bare`, `target-identifier` | `bare`      |

The corresponding environment variables are
`LIPPYCAT_LI_DELIVERY_TIMESTAMP_FORMAT` and
`LIPPYCAT_LI_DELIVERY_MATCHED_TARGET_FORMAT`. Explicit CLI flags override
environment variables and YAML. These keys are separate from `processor.li` and
`tap.li` settings. A synthetic configuration fragment preserving the defaults is:

```yaml
li:
  delivery:
    timestamp_format: legacy-12
    matched_target_format: bare
```

`legacy-12` retains the existing 12-octet timestamp extension. `etsi-8` emits
attribute 9 as unsigned 32-bit seconds followed by unsigned 32-bit nanoseconds in
network byte order, as specified by TS 103 221-2 clause 5.3.10. Standard output
accepts seconds from `0` through `4294967295`, including a valid fractional part
within the final second. Negative or overflowing seconds fail encoding; no
truncation, replacement time, omitted timestamp, or legacy fallback is used.
The reader accepts exactly 8 or 12 octets and rejects nanoseconds at or above
`1000000000` in either layout.

`bare` preserves the existing single-target SIP X2/RTP X3 value and keeps
attribute 17 absent from RADIUS X2. `target-identifier` emits the XML contents of
the provisioned X1 `TargetIdentifier`, with its type, proper escaping, and required
namespaces, without an outer `targetIdentifier` wrapper or XML declaration. For
example, a synthetic SIP target becomes
`<sipUri>sip:alice@example.invalid</sipUri>`. Typed output is available only when
one admitted target is unambiguous, including RADIUS X2. It deliberately omits
attribute 17 for multi-target tasks and for legacy username targets without a
recoverable X1 schema type. Other serialization failures fail encoding without
falling back to a bare value. These settings do not expand accepted target types
or change authorization, scope, direction, correlation, or task selection.

Release the dual-layout reader and concrete X1 success-response fixes first,
then the opt-in settings with their legacy defaults. Verify receiver support for
both timestamp layouts and both target representations before enabling either
standard output independently. After receiver verification, these options can be
added to an otherwise complete synthetic deployment command:

```bash
lc process --config /etc/lippycat/example.yaml \
  --li-delivery-timestamp-format etsi-8 \
  --li-delivery-matched-target-format target-identifier
```

The same options apply to `lc tap` and its protocol subcommands. Queued and
journaled frames retain their original encoded bytes through fan-out, recovery,
and authorized replay; changing either setting affects newly encoded product
only. A receiver can therefore see mixed legacy and standard traffic, including
after rollback. Resetting a setting does not rewrite a backlog. Keep receiver
support for legacy representations for the full lifetime of older records that
remain eligible for delivery; retaining that support longer is allowed. Any
future default change requires a separate release decision and explicit receiver
readiness confirmation. These encoding settings are independent of X1 policy
provisioning and evaluation.

## X2/X3 correlation compatibility invariant

With optional call-leg correlation disabled, the wire-level X2/X3 correlation ID is the FNV-1a
64-bit hash of the exact SIP Call-ID bytes. X2 signalling and every X3 media
stream carrying that Call-ID use the same value, regardless of SSRC, packet
direction, or SDP changes caused by a re-INVITE. Reuse of a Call-ID therefore
also reuses the correlation ID; the MDF must scope it with the XID and task time
window. Enabling optional grouping changes this derivation for adopted legs and requires
a coordinated MDF cutover.

## Optional SIP call-leg correlation

Call-leg correlation is disabled by default. Enable selected rules under
`processor.li.correlation` or `tap.li.correlation` only after verifying the signaling
and MDF profile. A grouped call uses the FNV-1a ID of its first selected Call-ID for X2
and X3; the MDF owns the final CIN interpretation and deduplication. Grouping changes
only Correlation IDs and their dependent sequence contexts. Source packets, payloads,
matched tasks, authorization, direction and destinations remain unchanged.

A retained first decision always wins. For a new eligible initial transaction, the order
is trusted session headers (H) and parent Call-ID references (P), SDP origin (S),
address chaining with the same called identity (R1), exact calling/called identity pair
(R2), then address chaining with rewritten numbers. H/P disagreement, ambiguity or an exact association without a common active task leaves
the leg separate, without trying weaker evidence. Unusable or ambiguous S falls through;
ambiguous weaker matches leave the leg separate. Enable each method independently. Already published groups are never
merged retrospectively.

`session_headers` accepts arbitrary valid SIP header names, matched case-insensitively.
Session-ID selects the initiating UUID: local in a request, remote in a response.
Valid generic parameters, including quoted values and escapes, do not affect UUID
selection. Nil or malformed UUIDs and a syntactically unusable single header supply no
key, allowing weaker matching. P-Charging-Vector
selects `icid-value`. Proprietary headers compare their complete nonempty values exactly
after trimming surrounding whitespace; case and semicolons remain significant.
Repeated identical usable keys are accepted; distinct valid keys, repeated remote
parameters and conflicting repeated headers remain terminal ambiguity. `parent_call_id_headers` contains
trusted headers naming one exact, case-preserved retained parent Call-ID; unknown, later
or self-referencing parents cannot regroup a published child.

R1 compares initial INVITE transport addresses within `address_window` and before the
relevant final response. `node_aliases` is a list of disjoint address lists, each
representing one node; it does not rewrite calling or called identities. Compare
complete identities within the configured normalization scope, never generic number
suffixes. R2 requires the exact pair within `number_window` and no address match; its capture-time
window is symmetric, including the boundary, so reversed arrival can match.
Rewritten-number R1 requires one eligible address candidate and no called-number
candidate. These heuristics can falsely group unrelated calls. R1 can collide for
concurrent calls to the same canonical called identity through a shared signaling node,
even with only one eligible prior group. R2 can collide for concurrent calls or rapid
redials sharing a canonical calling/called pair. Normalization and multiple-candidate
rejection do not make these keys unique session identifiers. Rewritten-address chaining
also cannot distinguish all unrelated parallel dialogs. Trusted H/P/S precedence remains
unchanged. Missing observations and A,C,B arrival in an A → B → C chain can leave one
call split. Investigate actual timing, setup, task, ambiguity, expiry and capacity
reasons: eligible address candidates suppress R2, and normalization does not widen its
`number_window`.

S compares the full SDP origin `(username, sess-id, nettype, addrtype,
unicast-address)`; version is revision metadata. Offer and answer roles remain separate;
an unknown role supplies no evidence. Distinct initial transactions update an
independent bounded history before matching. Reuse spanning more than
`sdp_origin_reuse_window`, or contradictory trusted values of the same header type,
suspends that origin. Retransmissions neither refresh observation TTL nor renew
suspension. Ordinary suspension deadlines are fixed; distinct use during a period renews it once
at expiry. The exact transaction set is bounded to 256 entries per origin and role.
Exhausting that set or the per-origin trusted-key bound quarantines only that origin;
any traffic, including retransmissions, restarts its traffic-free observation-TTL quiet
period because distinctness can no longer be established. This overload policy is
separate from ordinary suspension. Tracked-origin capacity exhaustion disables S
globally instead of evicting incomplete history. Candidate evidence carries an
observation generation: expiry, release or reset invalidates it permanently, and fresh
history cannot revive an older candidate.

Every group must retain a common active task generation across all member decisions.
Task edits, expiry and reactivation invalidate stale eligibility. Existing decisions
also pin X3-first and late-signaling legs. At startup, and after a decision cannot be
retained at capacity, `decision_horizon` blocks new adoption while restored adopted IDs
still apply. Transactions or forwarding delays beyond that horizon can defeat protection
of unpersisted standalone decisions. Activity, including RTP publication, refreshes
retention; terminal decisions use `terminal_grace`, and inactivity follows the
configured call lifecycle lifetime.

Common-task membership includes the administrative state incarnation as well as XID and
activation generation. Persistent deployments use the authenticated administrative store
incarnation; stateless deployments use a fresh runtime incarnation. Replacing
administrative storage or restarting without it therefore cannot make a reused XID and
generation join a stale restored group. Retained adopted decisions still reuse their
selected IDs, but new legs cannot join through stale task contexts.

An empty `store_file` disables restart persistence. Adopted decisions use a dedicated
authenticated encrypted store, separate from administrative LI state and journals.
Configure `store_key_file`, `store_key_id` and optional `store_read_keys` entries
`id=path`; use an independent 32-byte key and a protected directory. Initialize the
store offline with the node stopped. Corrupt or unauthenticated storage is a startup
error, not an empty replacement store.

```bash
openssl rand -out /etc/lippycat/keys/li-correlation.key 32
lc migrate li-correlation --output /var/lib/lippycat/li-correlation.enc \
  --key-file /etc/lippycat/keys/li-correlation.key --key-id correlation-1 \
  --max-records 100000
```

Rotate this store offline with `lc migrate li-correlation rotate`, following the key
rotation syntax of `lc migrate li-state --source-format=encrypted`. Keep previous keys needed to read
retained records. Before publication, a committed write selects the adopted ID;
confirmed noncommit selects standalone. An uncertain write publishes the adopted ID and
retries without changing a published decision. A crash before uncertainty resolves may
lose that adoption: restart stability explicitly excludes this window. Publication
includes admission to a deliverable queue, reorder buffer or spool; successful network
transmission is not the boundary.

The following defaults leave every matching rule off. Add only trusted header names and
explicitly enable chosen rules. `sdp_origin_observation_ttl` must exceed
`sdp_origin_reuse_window`; durations and capacities must be positive. Configure the same
keys under `tap.li.correlation` for tap.

```yaml
processor:
  li:
    correlation:
      session_headers: []
      parent_call_id_headers: []
      sdp_origin_matching: false
      sdp_origin_reuse_window: 30s
      sdp_origin_observation_ttl: 10m
      sdp_origin_suspend: 10m
      sdp_origin_max_tracked: 10000
      address_chaining: false
      address_chaining_rewritten: false
      number_chaining: false
      address_window: 2s
      number_window: 500ms
      node_aliases: []
      identity_profiles: []
      response_wait: false
      response_wait_window: 5ms
      max_pending_dialogs: 1000
      max_pending_packets: 10000
      max_pending_bytes: 16777216
      decision_horizon: 5m
      terminal_grace: 30s
      wait_timeout: 5s
      shutdown_timeout: 10s
      max_candidates: 10000
      max_records: 100000
      store_file: ""
      store_key_file: ""
      store_key_id: ""
      store_read_keys: []
```

### Scoped telephone identity profiles

`identity_profiles` defaults to `[]`, preserving existing exact comparison.
Each named profile defines a `namespace`, exact case-insensitive `sip_hosts`
and explicit `phone_contexts`. Global `tel:` identities require `global_tel`.
A numeric SIP user without `user=phone` requires `allow_numeric_sip`. Bare
digits become global only with `allow_bare_global` or a configured
`international_prefixes` interpretation. All these switches default to `false`
and lists to empty. Unmatched non-telephone usernames retain exact user/domain
comparison and user case. Profiles do not enable R1/R2, authorize matching,
change task filters or alter trusted-rule precedence.

Telephone keys remove permitted visual separators and retain global/local
status, local context, extensions, subaddresses and other identity-bearing URI
parameters. Local SIP identities without a context retain their host; an
explicit context must be allowed by `phone_contexts`. Global keys can cross
hosts only within the declared namespace. Different namespaces, local contexts,
extensions and tenants remain distinct. There is no last-N-digit or generic
suffix matching.

An explicit `phone-context` prevents implicit global interpretation by
`allow_bare_global` or `international_prefixes`. An explicit routing rewrite
can map the number, but its context remains part of the key. Telephone URI
parameter values are case-folded; SIP user and subaddress case is retained.
Escaped unreserved characters are normalized, while escaped reserved characters
cannot acquire numeric meaning. Duplicate identity parameters and malformed
contexts produce no key. Unknown profile fields are configuration errors.
Replacements may contain digits, a leading plus and valid numeric or named
captures; empty replacements and unknown captures are rejected.

A nonnumeric SIP routing prefix becomes telephone evidence only when a selected
profile permits telephone interpretation through `user=phone` or
`allow_numeric_sip` and an explicit full anchored rewrite matches the user.
For example, `^ROUTE([0-9]+)$` with replacement `+${1}` can interpret a synthetic
routing token in that profile. Arbitrary unmatched usernames retain exact
comparison; neither digits within a username nor an unscoped rule imply a
telephone identity.

With profiles enabled, unsupported URI header/query syntax after the host
suppresses weak identity evidence. A valid `?` before `@` belongs to the SIP
username and is preserved: `sip:alice?desk@voice.example.com` is distinct from
`sip:alice@voice.example.com`. It is not a post-host query such as
`sip:alice@voice.example.com?subject=example`.

`rewrite_rules` contains anchored Go-compatible regular expressions with
`pattern` and `replacement`. Rules inspect the original separator-stripped
number once; they do not form a stripping cascade. The resulting transform must
be idempotent. Overlapping profiles, conflicting rewrites, malformed identities,
non-idempotent results and empty or oversized outputs produce no usable
telephone key rather than selecting a favorable candidate. Invalid configured
patterns or replacements fail startup.

A configuration may contain at most 32 profiles, 64 hosts and 64 contexts per
profile, and 16 international prefixes and 16 rewrite rules per profile.
Names, namespaces and scope strings are limited to 256 bytes; patterns and
replacements to 512 bytes. URI inputs are limited to 4096 bytes and telephone
numbers to 128 bytes. These limits bound parsing and retained configuration;
they do not change the existing candidate or record limits.

This synthetic example permits an explicit international dial prefix on one
example SIP host. It does not enable a matching rule; choose R1/R2 separately
only after evaluating concurrency and task scope.

```yaml
processor:
  li:
    correlation:
      identity_profiles:
        - name: example-telephone
          namespace: example-tenant
          sip_hosts: [voice.example.com]
          phone_contexts: [example.com]
          global_tel: false
          allow_numeric_sip: true
          allow_bare_global: false
          international_prefixes: ["00"]
          rewrite_rules: []
```

`lc show status` exposes aggregate `li_call_correlation` telemetry when grouping is
enabled: adopted rules and standalone reasons, SDP observations, group-size buckets,
retained records and candidate/transaction/origin counts with configured limits,
suspended origins, blind-period cause and remaining nanoseconds, persistence status,
uncertain writes and unresolved writes. No Call-IDs, numbers, addresses or SIP header
values are included.

`pending_dialogs`, `pending_packets` and `pending_bytes` report current
response-origin queue usage, including persistence waiting and FIFO draining
after reservation. The aggregate `response_wait` map uses
fixed outcome keys: `waiting`, `request`, `timeout`, `pressure`, `cancelled`,
`cancelled_packets`, `shutdown_packets`, `finalized` and `rejected`. These are separate from
persistence `wait_timeouts` and deferred handoff usage. No profile patterns,
identities or Call-IDs are telemetry labels.

`unrecorded_decisions` counts reservation attempts lost at the record limit. Repeated
packets may increment it repeatedly; it is not a once-per-leg outcome count.

When a dedicated correlation store is owned, `li_call_correlation.storage` reports its
actual state, commit outcomes, faults, key IDs and cryptographic usage. This field is
absent for memory-only grouping; it never exposes store paths or key material.

Calling and called identities come from the complete extracted From/To URI, preferring
the address inside angle brackets. Extraction removes the `sip:`, `sips:` or `tel:`
scheme, URI/header parameters after `;` or `?`, and a single-colon SIP host port.
Comparison preserves the user or telephone value, including case and digits, and
lowercases only the host after `@`; IPv6 host spelling is preserved apart from case. It
uses this compatibility behavior when no identity profile is configured. Configured
profiles use a correlation-only parser, leaving authorization and direction extraction
unchanged.

SDP roles are learned from retained initial transactions. A retransmitted initial INVITE
can establish a previously missing offer without changing its first decision. A
response-only observation remains unknown; an observed request without SDP can establish
a delayed offer in a successful response. Its ACK answer requires a unique retained
Call-ID, From-tag and CSeq association, even when the ACK uses a new Via branch. Unknown
or ambiguous associations provide no S evidence. Raw SIP requires framed
`application/sdp` content; Content-Length bounds the body, so a following pipelined
message cannot become SDP evidence.

Restoring an adopted child preserves its original group ID and common-task context.
Seeing the original root Call-ID again intersects that retained context rather than
creating a broader group for the same ID. An empty intersection still preserves already
selected IDs but cannot admit another leg through correlation. Reactivated task
generations do not restore lost eligibility.

Matching windows use packet capture timestamps; a missing timestamp falls back to
processor time. Retention and observation expiry use processor time. Delayed batches
must still satisfy capture-time windows and retained deadlines; arbitrary forwarding
delay is not tolerated. Cleanup scans run during maintenance, while lookups reject
locally expired evidence between ticks.

### Response waiting before reservation

`response_wait` defaults to `false` and does not enable any matching method.
When enabled, an eligible response for an unseen Call-ID may retain immutable
packet snapshots before reserving a Correlation ID. `response_wait_window`
defaults to `5ms` and bounds this wait using local elapsed time. It does not
change the capture-time matching windows. Later packets do not renew the
deadline. Zero pending limits or window select defaults; negative values are invalid.
Dialog and packet limits cannot exceed 1000000 each, and the byte limit cannot
exceed 1073741824 (1 GiB). The corresponding observed initial INVITE supplies transaction
evidence; a response's transport direction cannot substitute for that request.

Packets admitted for the same waiting dialog, including associated X3, share
one first-decision boundary and retain admission order. Media must already be
associated with that dialog through the existing authorized path; waiting does
not infer ownership, a Call-ID or a task from another packet. A truly X3-first
dialog without a waiting response retains the existing standalone behavior.

`max_pending_dialogs` (default `1000`), `max_pending_packets` (default `10000`)
and `max_pending_bytes` (default `16777216`, 16 MiB) bound the undecided queue.
These are configured accounting limits, not process RSS or performance targets.
Their accounting includes retained metadata. They coexist with `max_candidates`,
`max_records`, the existing deferred persistence handoff and downstream queues;
processor snapshot admission also enforces its combined count/byte bounds.
Timeout or pending-capacity pressure selects standalone once and releases
eligible previously admitted packets in order. The packet causing pressure may
be rejected explicitly rather than admitted beyond the bound; a new dialog
that cannot enter the pending queue takes the ordinary standalone path. A
later INVITE keeps that selected ID. Request-backed adoption instead enters the
existing persistence decision and delivery path; an uncertain persistence
outcome never becomes an undecided response wait.

Finalizing a dialog that is still awaiting its first decision releases its
admitted signaling with a standalone ID and records `response_wait.finalized`
once. Associated media remains subject to the existing call-lifecycle gate.
An already reserved ID stays immutable. Retaining the response FIFO does not
extend `terminal_grace`.

Each released packet is revalidated against its original admission time, task
and call incarnations, authorization, destinations and product expiry. Task or
call invalidation, cancellation and shutdown can discard waiting products;
waiting does not extend their lifetime. The undecided queue is volatile: a
process failure loses its snapshots. Raw packets and canonical identity indexes
are not added to the correlation store. Waiting does not promise publication
after producer cancellation or callbacks after close.

### Persistence waiting after reservation

A single store owner performs storage I/O outside the correlator decision mutex.
Each adoption has one fixed `wait_timeout` deadline, starting when its decision is
reserved. Its default is 5 seconds; additional SIP/RTP packets do not renew it.
Synchronous callers can cancel their wait without cancelling the physical write.
Retained unrelated IDs remain usable; new adoption while the owner is occupied stays
standalone. Pending or unresolved uncertain membership cannot authorize another join.

Processor and tap retain at most `max_candidates` deferred packets (default 10,000)
and 32 MiB of accounted packet data globally outside the packet pipeline. These
limits apply to correlation-held handoffs, separately from capture buffers, RTP
reorder buffers and downstream delivery queues; accounted bytes are not a process
RSS limit. `wait_timeout` fixes the logical adoption decision deadline, not a strict
residence-time or shutdown-loss bound: scheduling and callback draining can extend
residence beyond it. At the wait deadline or when that handoff reaches its
count/byte bound, the reserved group ID is released as uncertain.
Earlier retained products drain in order; the packet causing pressure and subsequent
packets use that same ID instead of being rejected because of correlation capacity.
A new leg that cannot reserve deferred capacity stays standalone. Delivery still
rechecks authorization, call lifetime, destinations and product expiry using the
original admission time. Independent cancellation or downstream rejection can prevent
delivery; correlation does not extend product lifetime.

Once released, the selected ID cannot change even if the delayed write reports
NotCommitted. The physical owner remains exclusive until I/O returns; only then can
maintenance reconcile and retry the latest snapshot. Late completion cannot revive an
expired record, replace a newer decision or erase newer membership/retention changes.
Timeout does not imply a durable commit: a crash before uncertainty is resolved can
still lose an adopted ID's restart continuity.

`shutdown_timeout` defaults to 10 seconds and bounds the shared correlation shutdown
wait, including maintenance and close. Both timeout settings must be positive and are
independent of MDF socket timeouts, delivery drain deadlines, decision retention and
X3 maximum age. These defaults are operational policy, not throughput or latency gates.
Processor and tap shutdown cancel the producer context before closing correlation
and stopping delivery components. Correlation-held products can be discarded before
reaching the downstream delivery queue or journal; they are not gracefully drained
after cancellation. This cancellation boundary is separate from deadline/pressure
release during live operation, which remains subject to authorization, call lifetime,
product expiry and downstream acceptance. Standalone correlator `CloseContext` also
stops new work and suppresses pending handoffs even when their individual caller
contexts remain live. Graceful draining of those products would require coordinated
shutdown ordering that preserves authorization, a delivery context and call lifetime
through a bounded drain; allowing callbacks after close alone is insufficient.

If the shutdown budget expires, independent processor cleanup continues with an error
and warning. The active storage operation cannot be forcibly interrupted: its owner keeps
file locks, descriptors, keys and the cryptographic usage ledger, then closes them once
I/O finishes. A bounded caller return does not claim those resources are already freed.
Repeated close calls share that eventual cleanup and cannot start competing writers.

Activity and terminal-retention changes are coalesced into the next maintenance write.
Canonical persisted content determines whether a snapshot changed; repeated activity
at the same timestamp does not force a write. A changed activity timestamp is persisted
as the actual latest activity at the next commit. Restore uses the last confirmed
durable snapshot, so a crash before the next commit can lose recent activity or
finalization updates and shorten or lengthen restored retention. Publication bookkeeping
runs after delivery admission locks are released and preserves partial destination acceptance.

Configured storage must be available, initialized, authenticated and correctly bound
at startup. Recover offline by restoring an authenticated backup and its required keys
or investigating the store fault while the node is stopped. Explicitly clearing
`store_file` selects store-free operation and loses restart continuity; startup never
automatically downgrades to that mode or replaces a damaged store.

First-time grouping requires an observed initial INVITE or retained evidence for that
exact transaction. Responses alone, including valid CSeq zero, transport direction or
To-tags, cannot establish initial-request eligibility or SDP roles. Optional response
waiting delays reservation only; it does not change a retained decision or promote a
re-INVITE response into initial-request evidence.

`unresolved_writes` is an aggregate condition count: one per pending adopted decision
plus one when any uncertain snapshot remains unresolved. It does not count every dirty
record or historical write attempt. `uncertain_writes` counts observed uncertain outcomes.

`deferred_packets` and `deferred_bytes` report the current pending-packet handoff usage;
`deferred_rejected` is retained for status compatibility. Persistence-handoff
count/byte pressure releases eligible products instead of incrementing it;
response-wait snapshot rejections increment it alongside `response_wait.rejected`. `wait_timeouts` counts logical
adoption deadlines, `pressure_releases` counts early capacity releases and
`shutdown_timeouts` counts owners whose caller shutdown budget was exhausted.
These counts are separate from physical `uncertain_writes`; a timed-out write might
later report a definite outcome. Outcome reason keys remain stable across status
encoding; telemetry contains only aggregate counts.

## X2/X3 sequence-number policy

When attribute 8 is enabled, lippycat follows ETSI TS 103 221-2 clause 5.3.9.
Each `(PDU type, XID, Domain ID, NFID, IPID, Correlation ID)` context starts at
zero, increments independently, and wraps to zero after the maximum unsigned
32-bit value. X2 and X3 are separate contexts. The X2/X3 Domain ID is not an X1
delivery-destination `DId`, and fan-out of one encoded PDU to several MDFs does
not change its sequence number.

Without a journal, sequence state is in memory and restart starts new contexts
at zero. Operators must confirm that the MDF treats this as a new sequence epoch:
TS 103 221-2 does not define a sequence-reset signal. With a persistent interface,
its journal restores sequence high-water marks before live encoding. Successful
delivery, normal call completion, expiry, purge and revocation preserve these
checkpoints; replay sends the original encoded sequence number. A reused Call-ID
has a fresh internal call incarnation while retaining the wire correlation value
and the next sequence value for that wire context.

### X2/X3 application keepalive

Application keepalive is disabled by default and is configured independently
for X2 and X3. Enabling `--li-delivery-x2-keepalive` or
`--li-delivery-x3-keepalive` requires the MDF to return a KeepaliveAck on the
same TLS association with the identical sequence number before that
interface's TIME_P2. A missing, malformed, or wrong-sequence acknowledgement
does not refresh liveness; expiry disconnects and reconnects only that
interface and reports a delivery fault.

Inbound keepalive acknowledgement is a separate, disabled-by-default role.
Enable it per interface with
`--li-delivery-x2-ack-inbound-keepalive` or
`--li-delivery-x3-ack-inbound-keepalive`. A valid request is then answered on
the same association with its sequence echoed. This allows bidirectional
keepalive only when the MDF profile has been verified to support it.

Per-destination X2 and X3 statistics expose sent, acknowledged, timed-out,
disconnected, reconnected, inbound, inbound-acknowledged, unexpected, and
malformed control-PDU counters. Unexpected control traffic is counted without
limit while its warning log is rate-limited.

## Overview

lippycat implements the following ETSI interfaces for lawful interception:

| Interface | Purpose                           | Protocol       | Specification |
| --------- | --------------------------------- | -------------- | ------------- |
| **X1**    | Administration (ADMF ↔ NE)        | XML/HTTPS      | TS 103 221-1  |
| **X2**    | IRI delivery (signaling metadata) | Binary TLV/TLS | TS 103 221-2  |
| **X3**    | CC delivery (content)             | Binary TLV/TLS | TS 103 221-2  |

**Architecture:**

```mermaid
flowchart LR
    ADMF["ADMF"]

    subgraph Processor[lippycat Processor]
        X1["X1 Server :8443"]
        LIM["LI Manager"]
        ENC["X2/X3 Encoder"]
        DC["Delivery Client"]
    end

    MDF["MDF"]

    ADMF <-->|X1 HTTPS| X1
    X1 <--> LIM
    LIM --> ENC
    ENC --> DC
    DC -->|X2/X3 TLS| MDF
```

## Build Requirements

LI support is compiled via the `li` build tag:

```bash
# Build processor with LI support
make processor-li

# Build complete suite with LI support
make build-li

# Verify non-LI builds exclude LI code
make verify-no-li
```

LI code is completely excluded from standard builds through dead code elimination.

## Encrypted managed storage

LI requires an initialized encrypted managed-filter store. `--filter-store-mode=auto`
selects encryption when `--li-enabled` is effective; explicit YAML mode is rejected.
LI-disabled deployments retain editable YAML by default. The filter path remains
`--filter-file`; a custom path must contain the selected format.

Provision private store/key directories owned by the service account. Each enabled
store needs its own independently generated raw 32-byte key; do not copy one key
between filters, administrative state, X2, and X3. Keep key references in
configuration and key bytes in private files. For example, after provisioning the
directories, run as their owner:

```bash
umask 077
openssl rand -out /etc/lippycat/keys/filters.key 32
openssl rand -out /etc/lippycat/keys/li-state.key 32
lc migrate filter-store --init --destination /var/lib/lippycat/filters.enc \
  --key-id filters-1 --key-file /etc/lippycat/keys/filters.key
lc migrate li-state --init --destination /var/lib/lippycat/li-state.enc \
  --key-id state-1 --key-file /etc/lippycat/keys/li-state.key
```

For an existing installation, stop the node and use explicit YAML/JSON migration
instead of `--init`; see [offline migration](../cmd/migrate/README.md). No runtime
format guessing, automatic plaintext conversion, or automatic plaintext backup
occurs. Keep interrupted-operation metadata and use the identical command with
`--resume`. Encrypted snapshots use `--source-format=encrypted` for offline key
rotation; LI journals use `lc migrate li-journal`. Follow the separate
[rotation procedures](../cmd/migrate/README.md) and retain required prior keys.

Configured `--li-state-file` persistence requires `--li-state-key-file` and
`--li-state-key-id`. Empty `--li-state-file` disables administrative persistence
where persistent replay does not require it. Up to four prior keys can be provided
with `--li-state-read-key=id=path`. Settings use each role's
`li.state_file`, `li.state_key_file`, `li.state_key_id`, and `li.state_read_keys`.
Explicit `LIPPYCAT_PROCESSOR_LI_STATE_*` / `LIPPYCAT_TAP_LI_STATE_*` environment
references follow CLI > environment > YAML precedence, including empty values;
prior-key environment values are one CSV record. No raw key bytes belong in YAML.

Administrative migration preserves task/destination identities, generation
watermarks, cleanup obligations, and timestamp instants. Restored tasks require
current authorization reconciliation. The encrypted state also pins the original
RADIUS allocator path; changing the administrative file path never selects a fresh
counter sidecar. Supply `--radius-state-file` to migration if the old node used a
custom allocator. The sidecar remains separate and unencrypted.

## Quick Start

### 1. Generate Certificates

LI interfaces require mutual TLS. Generate certificates for:

- X1 server (processor ↔ ADMF)
- X2/X3 delivery (processor → MDF)

See [LI_CERTIFICATES.md](LI_CERTIFICATES.md) for detailed certificate setup.

### 2. Start Processor with LI

```bash
lc process --listen :55555 \
  --tls-cert=server.crt --tls-key=server.key \
  --li-enabled \
  --filter-file /var/lib/lippycat/filters.enc \
  --filter-store-key-id filters-1 --filter-store-key-file /etc/lippycat/keys/filters.key \
  --li-state-file /var/lib/lippycat/li-state.enc \
  --li-state-key-id state-1 --li-state-key-file /etc/lippycat/keys/li-state.key \
  --li-x1-listen :8443 \
  --li-x1-tls-cert x1-server.crt \
  --li-x1-tls-key x1-server.key \
  --li-x1-tls-ca admf-ca.crt \
  --li-admf-endpoint https://admf.example.com:8443 \
  --li-admf-tls-cert x1-client.crt \
  --li-admf-tls-key x1-client.key \
  --li-admf-tls-ca admf-ca.crt \
  --li-delivery-tls-cert delivery-client.crt \
  --li-delivery-tls-key delivery-client.key \
  --li-delivery-tls-ca mdf-ca.crt
```

### 3. Configure via YAML

```yaml
# ~/.config/lippycat/config.yaml
processor:
  listen_addr: ":55555"
  tls:
    enabled: true
    cert_file: "/etc/lippycat/certs/server.crt"
    key_file: "/etc/lippycat/certs/server.key"

  filter_file: "/var/lib/lippycat/filters.enc"
  filter_store:
    mode: auto
    key_file: "/etc/lippycat/keys/filters.key"
    key_id: "filters-1"

  li:
    state_file: "/var/lib/lippycat/li-state.enc"
    state_key_file: "/etc/lippycat/keys/li-state.key"
    state_key_id: "state-1"
    enabled: true

    # X1 server (receives requests from ADMF)
    x1_listen_addr: ":8443"
    x1_tls_cert: "/etc/lippycat/li/x1-server.crt"
    x1_tls_key: "/etc/lippycat/li/x1-server.key"
    x1_tls_ca: "/etc/lippycat/li/admf-ca.crt"

    # X1 client (sends notifications to ADMF)
    admf_endpoint: "https://admf.example.com:8443"
    admf_tls_cert: "/etc/lippycat/li/x1-client.crt"
    admf_tls_key: "/etc/lippycat/li/x1-client.key"
    admf_tls_ca: "/etc/lippycat/li/admf-ca.crt"
    admf_keepalive: "30s"

    # X2/X3 delivery (to MDF)
    delivery_tls_cert: "/etc/lippycat/li/delivery.crt"
    delivery_tls_key: "/etc/lippycat/li/delivery.key"
    delivery_tls_ca: "/etc/lippycat/li/mdf-ca.crt"
    delivery_tls_pinned_cert:
      - "sha256:abc123..." # Optional: pin MDF certificates
```

## X1 Interface (Administration)

The X1 interface provides task and destination management. Successful
`CreateDestination`, `ModifyDestination`, `RemoveDestination`, `Ping`,
`ActivateTask`, `DeactivateTask`, and `ModifyTask` requests return their concrete
response type and exactly one `oK` value of `AcknowledgedAndCompleted`. The server
acknowledges synchronous completion; X1 protocol errors remain typed XML
responses over HTTP 200.

### Supported Operations

| Operation         | HTTP Method | Path  | Description           |
| ----------------- | ----------- | ----- | --------------------- |
| Ping              | GET         | /Ping | Health check          |
| CreateDestination | POST        | /     | Register MDF endpoint |
| ModifyDestination | POST        | /     | Update MDF endpoint   |
| RemoveDestination | DELETE      | /     | Remove MDF endpoint   |
| ActivateTask      | POST        | /     | Create intercept task |
| ModifyTask        | POST        | /     | Update intercept task |
| DeactivateTask    | POST        | /     | Stop intercept task   |
| GetTaskDetails    | GET         | /     | Query task status     |

### X1 Request Format

Requests use XML per ETSI TS 103 221-1 schema:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<activateTaskRequest>
  <x1RequestMessage>
    <admfIdentifier>ADMF-001</admfIdentifier>
    <x1TransactionId>550e8400-e29b-41d4-a716-446655440000</x1TransactionId>
    <messageTimestamp>2025-12-27T10:30:00Z</messageTimestamp>
    <version>v1.13.1</version>
  </x1RequestMessage>
  <taskDetails>
    <xId>a1b2c3d4-e5f6-7890-abcd-ef1234567890</xId>
    <targetIdentifiers>
      <targetIdentifier>
        <sipUri>sip:alice@example.com</sipUri>
      </targetIdentifier>
    </targetIdentifiers>
    <listOfDIDs>
      <dId>d1e2f3g4-h5i6-7890-jklm-nop123456789</dId>
    </listOfDIDs>
    <deliveryType>X2andX3</deliveryType>
    <implicitDeactivationAllowed>true</implicitDeactivationAllowed>
  </taskDetails>
</activateTaskRequest>
```

### Supported Target Types

| Target Type    | X1 Element          | Example                  | Filter Type                          |
| -------------- | ------------------- | ------------------------ | ------------------------------------ |
| SIP URI        | `<sipUri>`          | `sip:alice@example.com`  | FILTER_SIP_URI                       |
| TEL URI        | `<telUri>`          | `tel:+15551234567`       | FILTER_PHONE_NUMBER                  |
| E.164 Number   | `<e164Number>`      | `+15551234567`           | FILTER_PHONE_NUMBER                  |
| IPv4 Address   | `<ipv4Address>`     | `192.168.1.100`          | FILTER_IP_ADDRESS                    |
| IPv4 CIDR      | `<ipv4Cidr>`        | `10.0.0.0/8`             | FILTER_IP_ADDRESS                    |
| IPv6 Address   | `<ipv6Address>`     | `2001:db8::1`            | FILTER_IP_ADDRESS                    |
| IPv6 CIDR      | `<ipv6Cidr>`        | `2001:db8::/32`          | FILTER_IP_ADDRESS                    |
| NAI            | `<nai>`             | `user@realm.example.com` | RADIUS compound / exact User-Name    |
| Subscriber MAC | `<macAddress>`      | `02:00:00:00:00:01`      | RADIUS compound / Calling-Station-Id |
| RADIUS AVP     | `<radiusAttribute>` | `57086C696E652D61`       | RADIUS compound / exact AVP          |

### RADIUS X1 authorization and NAI migration

X1 `nai` now selects the complete RADIUS User-Name bytes, case-sensitively,
without stripping realms, normalization, substring matching, or SIP parsing.
NAIs must satisfy the RFC 7542 grammar and already be NFC. Intentional non-NAI
account bytes use a complete User-Name `radiusAttribute`. SIP interception must
use an explicit `sipUri` target; existing NAI tasks are never converted to SIP
URI tasks.

The accepted `radiusAttribute` subset is one complete hexadecimal AVP: User-Name
(type 1), NAS-Port-Id (87), or vendor 3561/type 1 Agent-Circuit-Id (26). Outer and
inner lengths must match; unsupported vendors, types and concatenated AVPs are
rejected. Serialization uses uppercase hex. All RADIUS targets within one task
are conjunctive; a task cannot mix RADIUS and SIP/IP targets. See the
[identity contract](design/radius-identity-contract.md) for binary examples.

Provisioning requires an explicit dedicated POI scope. The embedding application
sets `li.ManagerConfig.RADIUSScope` (operator scope, profile revision and optional
origin/interface restrictions), or `processor.Config.LIRADIUSScope`. X1 and ADMF
identifiers are bound to this deployment policy, never used to infer scope.
MAC provisioning also requires `RADIUSMACProfile` / `LIRADIUSMACProfile` set to
`calling-station-id-uppercase-hyphen-v1`. X1 MAC syntax is six lowercase
colon-separated octets; captured Calling-Station-Id must use the configured
uppercase hyphen convention. CLI deployments bind these policies with
`--li-radius-operator-scope`, `--li-radius-profile-revision`, optional
`--li-radius-origin-node` / `--li-radius-source`, and `--li-radius-mac-profile`.
Shared YAML uses `li.radius.*` and environment uses `LIPPYCAT_LI_RADIUS_*`.
For local tap capture, ordinary `--radius-operator-scope` and
`--radius-profile-revision` must match the LI binding. See the
[RADIUS operator guide](RADIUS.md#tap-poi-and-mdf-setup) for a complete tap POI
example, exact flag/key reference, NatParas resolution and known-line verification.

RADIUS tasks accept only `X2Only`, with explicitly X2-enabled destinations.
One compound filter carries the task UUID, activation generation, complete
criteria and scope. Its filter and criterion revisions equal that generation.
Modification (including destination or timing changes), expiry, deactivation and
reactivation invalidate old authorization. Direct criteria are checked against
captured bytes; inherited criteria require a unique request association and the
complete current generation. A generic filter ID never authorizes RADIUS.

Restart withdraws persisted RADIUS/legacy NAI filter IDs before listeners start.
Pending and active RADIUS tasks require ADMF confirmation or explicit provisioning
and a fresh generation; old queued product is not replay-authorized. Legacy NAI
tasks with missing scope or unsupported delivery remain disarmed until corrected.
Retained deactivated/failed legacy NAI identities stay inactive; provision a new
XID when the corrected scope or service differs from the retained identity.
Reconciliation replaces valid scoped definitions and revokes invalid RADIUS
replacements. Legacy migration requires filter inventory support to find obsolete short IDs.
Failed filter withdrawal blocks startup; failed runtime withdrawal
cannot preserve authorization for a rejected replacement. Keep durable LI state
and filter state together so generation watermarks survive ID reuse.

Local tap batches establish capture origin internally. Direct hunter streams
require verified mutual TLS with a certificate identity matching the batch hunter
ID, which must also match the observation origin. Trust is internal and is not
forwarded in protobuf. Insecure streams, server-only TLS and unverified relayed
origins continue ordinary outputs but cannot authorize RADIUS LI. Synthetic
direct hunt/process parity and reconnect/snapshot verification have passed.
Upgrade both endpoints for authoritative filter snapshots; legacy processors
cannot reconcile registration-gap deletions. Relay-origin authorization remains
unsupported. Production MDF and operator acceptance remain external gates.

### Raw RADIUS X2 delivery

Authorized RADIUS observations use a dedicated format-11 encoder and the shared
queued TLS X2 delivery path. The payload is the original validated RADIUS message;
Ethernet/IP/UDP encapsulation and padding remain only in ordinary packet outputs.
Capture timestamps and UDP endpoints are conveyed separately. Subscriber-relative
Payload Direction remains Unknown for both requests and responses. SIP metadata,
Call-ID and normalized metadata output are not prerequisites.

The authoritative processor reserves persistent Correlation ID ranges before use.
Set `processor.Config.LIRADIUSCorrelationStateFile`, or configure `LIStateFile` to
use its path plus `.radius-correlation`. The parent directory must exist and be
writable. NFID and IPID both use `ProcessorID`; missing identity or storage causes
RADIUS X2 encoding to fail closed and increments the existing X2 error counter.
Ordinary outputs continue. CLI deployments use
`--li-radius-correlation-state-file`, YAML `li.radius.correlation_state_file`, or
`LIPPYCAT_LI_RADIUS_CORRELATION_STATE_FILE`; the default is empty and retains the
LI-state-path fallback. Set `--li-radius-transaction-timeout` (YAML `li.radius.transaction_timeout`,
environment `LIPPYCAT_LI_RADIUS_TRANSACTION_TIMEOUT`) to the capture association
lifetime; it defaults to 30 seconds and accepts 1 second through 5 minutes.
`tap radius` rejects mismatched capture/LI lifetimes. Remote processors must use
their hunter deployment lifetime;
see [RADIUS configuration](RADIUS.md#shared-flags-and-configuration).

Keep the reservation file and its `.lock` file on durable storage supporting
exclusive file locks and atomic rename. Every encoder sharing NFID/IPID must use
the same shared state path; concurrent owners of that path are rejected. Different
paths on different hosts cannot detect duplicate configured identities, so assign
separate ProcessorIDs to independent POIs. Never delete or roll back reservation
storage while retaining the same ProcessorID. Restart skips unused reserved IDs;
resetting storage requires a new ProcessorID.

Request retransmissions and uniquely associated responses share an allocation
across task XIDs during the configured request lifetime (30 seconds by default). Orphan or ambiguous direct
matches use observation-scoped allocations. The map is bounded by 65,536 entries
and 16 MiB; expiration cleanup runs at most once per second. Expired exchange
observations and allocation/encoding failures suppress X2 only. Each captured
matching datagram remains a delivery opportunity; serialized retries retain their
Correlation ID and sequence. Destination and task generations use the existing
queue lifecycle safeguards. Persisted RADIUS product is not replay-authorized.

Synthetic tap pipeline tests verify a local mutual-TLS MDF receiver, exact payloads,
sequence/correlation, queue pressure, destination removal, encoder failure and
shutdown with ordinary PCAP/log outputs active. Receiving-MDF agreement and
production operator traces remain external acceptance gates; these tests do not
establish production interoperability.

### Delivery Types

| Type    | Description                | X2 (IRI) | X3 (CC) |
| ------- | -------------------------- | -------- | ------- |
| X2Only  | Signaling metadata only    | ✓        |         |
| X3Only  | Content only               |          | ✓       |
| X2andX3 | Both signaling and content | ✓        | ✓       |

### X1 Error Codes

| Code | Name                     | Description                                                     |
| ---- | ------------------------ | --------------------------------------------------------------- |
| 100  | GenericError             | General error; reactivation identity differs from retained task |
| 101  | RequestSyntaxError       | Invalid XML                                                     |
| 300  | XIDAlreadyExists         | Task XID exists                                                 |
| 301  | XIDNotFound              | Task XID not found                                              |
| 302  | DIDAlreadyExists         | Destination DID exists                                          |
| 303  | DIDNotFound              | Destination DID not found                                       |
| 400  | DeliveryNotPossible      | Cannot deliver to MDF                                           |
| 401  | TargetNotSupported       | Unsupported target type                                         |
| 402  | DeliveryTypeNotSupported | Unsupported delivery type                                       |

A repeated `ActivateTask` for an equivalent active or pending task is an
idempotent retry: it returns success without reinstalling filters or changing
the activation generation. A new, authenticated `ActivateTask` may reactivate
a retained deactivated task (tombstone) only when its protected interception
identity is unchanged. The protected identity is the XID, delivery type, and
canonical set of target type/value pairs; target order and exact duplicates do
not matter. Destination IDs, mediation start/end times, and lifecycle options
may be replaced, but the complete replacement must pass current validation.
Generic retained-task reactivation requires a complete mediation window even
when `--li-admf-complete-task-contract` is disabled. An explicitly open end is
valid; omitted mediation details are not. This requirement does not change
compatibility-mode first activation or an equivalent active/pending retry.

If a retained task's protected identity differs, activation fails closed with
error 100 and the stable description `retained task's interception identity
differs` (followed by the XID). It is deliberately not error 300. Suspended and
failed tasks cannot be reactivated with `ActivateTask`.

### ADMF startup recovery

With startup synchronization enabled, a transient `GetAllDetails` failure keeps
recovery pending. The manager retries after 1 second with exponential backoff
capped at 30 seconds, independently of the periodic reconciliation interval;
each attempt uses the configured sync timeout (30 seconds by default).
Shutdown cancels the request or backoff and joins the recovery worker.

Persisted tasks remain disarmed candidates until the ADMF confirms their
presence and delivery destinations. A complete snapshot conflicting with a
persisted X1 definition permits only their common authorized scope, as described
below. An empty or expired intersection remains disarmed. The conflict does not
authorize buffered replay.
Tasks requiring explicit deactivation retain their activation generation across
restart even after `EndTime`; replay still requires equivalent ADMF confirmation.
After upgrading from versions that treated every elapsed end as historical,
these existing tasks can re-arm following ADMF confirmation. An elapsed nominal
end does not terminate a task with implicit deactivation disabled.
Wrong response types or missing NE
status, task-list, or destination-list sections are rejected before applying any
state; present empty lists remain valid. Valid entries in a partial snapshot
can be applied, but conversion or activation failures keep recovery pending.
Orphan decisions use independently validated identifier membership: a listed
task whose definition cannot be converted is still present, while reliably absent
tasks remain eligible for the existing consecutive-poll cleanup. Unknown or
duplicate identifiers suppress cleanup; destination failures alone do not hide
known task absence. Destination cleanup also respects retained task references.
After a usable partial snapshot, periodic
reconciliation continues alongside startup retries, so a failing entry cannot
starve reconciliation of other tasks. Failure logs identify the entry index and
valid task or destination UUID without target content. Known filters for a refused task without
an active local owner are withdrawn. Repeated equivalent snapshots preserve
delivery queues, filter state, and activation generations. Complete snapshots
retain the existing protection against removing every active task on an empty
ADMF response. Unsupported `GetAllDetails` is terminal: candidates remain
disarmed and must be provisioned through X1.

`lc show status` exposes `li_startup_sync` (also available through
`Stats().StartupSync` / `StartupSyncStatus()`) with states `pending`,
`retryable_failure`, `succeeded`, or `unsupported`, with attempt count, last
failure, last attempt time, and successful recovery time. An empty state means
startup sync was not requested. Pending synchronization may leave tasks unarmed;
a partial snapshot can have armed valid tasks while recovery remains pending.
The object is absent when LI is disabled. Logs report pending recovery, retries, and
recovery without target content.

The separate `li_reconciliation` status object describes the latest startup or
periodic snapshot: source, state, attempt count and time, task/destination/total
failure counts, and suppression flags for task and destination orphan removal.
Its `failures` list retains at most 32 details, with a fixed category, entry kind,
zero-based index (or -1 for a request/list failure), and validated UUID when
available. `failures_truncated` counts omitted details. This limit bounds
diagnostics only; it does not limit processing or authorization checks. Raw
identifiers, selectors, destination addresses, and remote error text are excluded.
`warnings_suppressed` counts repeated identical failure warnings omitted from
logs. Retries continue independently; changed failures and recovery are logged.
The object is omitted when LI is disabled.

The separate NE startup notification uses bounded X1 client retries and its own
cancellable request. Retried issue reports retain their semantic content and use
a new transaction UUID, following [TS 103 221-1 V1.22.1 clause
5.2.3](https://www.etsi.org/deliver/etsi_ts/103200_103299/10322101/01.22.01_60/ts_10322101v012201p.pdf).
Notification acknowledgment never substitutes for authoritative state sync.

### Complete task contract and definition convergence

Compatibility mode is the default. An ADMF pull that omits mediation details can
admit a new task, but its window is **unknown**, rather than an explicitly
open-ended grant. Such a task depends on explicit ADMF deactivation (or a
terminating fault) until a complete definition supplies its lifecycle fields.
Partial pulls never clear a known start, end, or explicit implicit-deactivation
value. A present, complete mediation definition with no end is explicitly
open-ended; omission of the mediation definition is not.
The mandatory targets, task DID list, and delivery type in a partial pull still
restrict a held definition. The NE intersects those fields with the held scope,
retains its known window, and reports differences as a conflict. A DID that
remains configured globally but is absent from this task is not authorized for
that task. An empty intersection disarms it. Partial input cannot arm a strict
candidate or confirm a restored task under the complete-task contract; any
restrictions are retained while confirmation remains pending.

Enable `--li-admf-complete-task-contract` only after establishing that the ADMF
returns complete task definitions, including mediation start and optional end.
When mediation details are present, an omitted `implicitDeactivationAllowed`
defaults to false; an open-ended task does not need to supply the flag.
The corresponding YAML key is
`processor.li.admf_complete_task_contract` for process and
`tap.li.admf_complete_task_contract` for tap; both default to `false`.
The environment variables are
`LIPPYCAT_PROCESSOR_LI_ADMF_COMPLETE_TASK_CONTRACT` and
`LIPPYCAT_TAP_LI_ADMF_COMPLETE_TASK_CONTRACT`. The policy is read at startup.
Changing configuration does not switch live tasks in place.

With the contract enabled, new incomplete snapshot tasks remain non-enforcing
candidates outside the registry and filter admission path until a complete
snapshot or X1 activation arrives. The first full X1 activation can replace a
pull-owned definition, including a complete but stale snapshot or a partial
task with a missing start, through the normal
filter, delivery, durable-state, and authorization-generation barriers.
Equivalent activation retries remain no-op reads. A partial snapshot never
confirms buffered X2/X3 replay, even in compatibility mode; replay requires a
complete equivalent authorized definition and the correct activation generation.

Before enabling strict mode, repair held unknown-window tasks or establish that
a complete startup snapshot will replace them. Startup refuses the transition
when previously enforcing or pending unknown definitions remain unresolved.
Verify repair through a schema-valid X1 `GetTaskDetails`
read-back or an equivalent authoritative check of the complete start, end, and
implicit-deactivation fields. An activation reassertion or error code alone is
not evidence that the effective definition is complete.

Complete snapshots can repair pull-owned or legacy restored definitions. For a
pull-owned task without an existing conflict, a complete snapshot can replace
the definition even when the scopes are disjoint. Once a conflict exists,
subsequent snapshots are constrained by the intersection rules below regardless
of pull ownership. See [recovery behavior](#recovering-a-narrowed-or-disarmed-task)
for the distinction between first push promotion and push-owned recovery.
Persisted X1 ownership survives restart. The bundled X1 schema has no per-task monotonic
revision; response timestamps and local snapshot lock ordering do not establish
freshness. For push-owned tasks or tasks already in conflict, a complete
conflicting pull restricts enforcement to the common scope
of the held and snapshot definitions, both live and after restart:

- The later start and earlier effective cutoff apply. An end is a cutoff only
  when implicit deactivation is enabled; an absent cutoff is unbounded.
- Only canonical target identities present in both definitions remain. No new
  CIDR or pattern-overlap inference is performed.
- Destinations must occur in both tasks' DID lists and be successfully confirmed
  by the snapshot's destination definitions. Global DID existence is insufficient.
- Delivery is the intersection of allowed interfaces. `X2andX3` with `X2Only`
  allows only X2; `X2Only` with `X3Only` allows neither.

An empty or expired intersection disarms the task and retains conflict diagnostics.
A future start remains pending without capture filters. Repeated pulls may
restrict further but cannot restore withdrawn scope. An exact later pull does not
clear the conflict. An active or pending task with a nonempty narrowed definition
can be modified through authenticated X1 `ModifyTask`; omitted fields retain the
effective narrowed values. A conflict-disarmed task rejects every `ModifyTask`,
including a routine end-time renewal or a modification supplying all mutable
fields. Its retained definition is diagnostic scope and cannot safely serve as
the base of a patch. Use the recovery procedure below. Push ownership remains
intact;
replay stays unconfirmed while the conflict is unresolved. Narrowing changes the
authorization generation and revokes affected old-generation queued delivery;
bytes already written cannot be recalled. Failed narrowing closes admission
process-wide until restart and reconciliation. Current administrative transactions
share a durable owner, and a failed reservation, revocation, or filter transaction
does not establish durable task-local isolation. Removing a filter alone is not
enough to reopen admission safely. Successful narrowing leaves unrelated tasks
running; the global barrier applies to failures, not ordinary conflicts.

#### Recovering a narrowed or disarmed task

| Task condition                                                                            | Authenticated recovery operation                                                                                                                                                 |
| ----------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Active/pending with nonempty narrowed scope; intended change is supported by modification | Send `ModifyTask` with the intended changed fields. An end-only renewal preserves narrowed targets, destinations, delivery type, and start.                                      |
| Conflict-disarmed, or start must change; retained targets and delivery type are unchanged | Confirm deactivation (send `DeactivateTask` if needed), then send a complete `ActivateTask` for the same XID with the intended window, targets, destinations, and delivery type. |
| Lifecycle recovery must change retained targets or delivery type                          | Confirm deactivation of the old XID, then activate a complete definition under a new XID.                                                                                        |

An empty `ModifyTask` on a narrowed conflicted task returns X1 error 100
(`modification not allowed`) and preserves the conflict, reporting state, and
generation. Supply at least one supported task field. An explicitly supplied
field counts even when its value is unchanged; ordinary validation still applies.
Successful explicit modifications can resolve the conflict, and omitted fields
retain the narrowed values. End-only renewals keep their existing behavior.

For example, if a snapshot moves a task's start into the future, `ModifyTask`
cannot restore the earlier start. Deactivate it and activate a complete definition
with the intended start and unchanged protected identity. If target narrowing
removed a selector and lifecycle recovery must restore it, use a new XID for the
replacement rather than changing the old tombstone's identity.

Do not send a lifecycle reactivation until read-back confirms deactivation. A
suspended conflict-disarmed task can expire under its held window: a nonzero
`EndTime` is an effective cutoff only when `ImplicitDeactivationAllowed` is true.
Disarming retains that held window rather than the failed snapshot's cutoff.
After implicit deactivation completes, no additional `DeactivateTask` is needed.
A nominal end with implicit deactivation disabled does not cause this transition.
The retained-task identity, completeness, and fresh-generation requirements still
apply after expiry.

If an operation fails or the process stops between operations, read back the
task state and complete recovery through X1; do not edit persisted records. A
complete activation can explicitly specify no end, and an omitted `implicitDeactivationAllowed`
retains its established false default. Complete does not mean time-bounded.

Disarmed modification returns X1 error 100 (`modification not allowed`). An
incomplete generic reactivation returns the existing invalid-task error mapping.
Clients that previously omitted mediation details on retained-task reactivation
must now send them, including in compatibility mode. RADIUS retains its separate
activation contract. An equivalent active/pending activation retry is still a
no-op. Recovery reserves fresh authorization generations and does not authorize
old-generation X2/X3 queues or replay. Neither an equal snapshot nor deactivation
erases the protected identity while the task record remains retained. Tombstones
are normally eligible for purge after 24 hours; outstanding durable obligations
can extend retention. After purge the old identity is no longer compared. See
[tombstone retention](#explicit-tombstone-reactivation) for the configuration and
generation safeguards. Use a new XID when replacing an identity rather than
waiting for purge.

Pull-owned tasks have a separate first-push path. A complete authenticated
`ActivateTask` can replace an active or pending pull-owned definition, including
its start, and establish push ownership through the existing authorization and
durability checks. This promotion is distinct from an equivalent retry of an
already push-owned activation, which is a no-op. A differing activation against
an active or pending push-owned task is rejected; use modification or the
lifecycle procedure above. A conflict-disarmed task cannot use first-push
promotion, even if it is pull-owned. Pull ownership also does not let later
snapshots clear an existing conflict or restore withdrawn scope.

Conflict state is persisted; report acknowledgment is process-local. Entry,
restoration, and meaningful scope changes log a warning and queue a schema-valid
`Warning` task report. A single manager worker sends reports with bounded client
retries and retries failed reports with exponential backoff: 30 seconds, 1 minute,
2 minutes, 4 minutes, then every 5 minutes until a valid correlated ADMF
acknowledgment arrives. The cap is a retry policy, not a delivery deadline.
The oldest pending deadline is serviced first. Equivalent polls do not create
duplicate work or warnings and do not reset backoff.
Restart reports unresolved conflicts again. Resolution cancels obsolete reporting,
and acknowledgment does not clear the enforcement conflict.

Existing state files remain readable, including the explicit false/empty conflict
fields written by `3b387355`. The writer now omits default-valued
`ConflictDisarmed` and `ConflictReason`, allowing unaffected state to be decoded
by `702c2c3f`. Non-default conflict metadata remains mandatory evidence: older
readers reject it, and it must not be stripped to make downgrade appear to work.
Successful decoding alone does not establish safe authorization after downgrade.

#### Persistence backup and rollback

Before an upgrade, stop the relevant processor/tap and delivery owners. Back up
administrative state and the applicable X2/X3 journal directories as one
consistent set, including controls, checkpoints, sequence/usage history, and
storage metadata. Record the matching binary version and configuration. Retain
every required encryption key separately under appropriate access controls.
Copying only the main state file is insufficient.

For rollback, keep the owners stopped while restoring the matching binary,
configuration, and complete consistent backup set. Never place an older
administrative snapshot over newer journals. Authenticated storage does not
detect a coherent rollback: the backup may omit later withdrawals or refer to
older generations. Establish current ADMF authority during startup reconciliation
before interception and apply the existing exact task/destination generation,
expiry, and replay-approval checks before replay. If current authority cannot be
established safely, keep interception and replay disarmed.

A downgrade to `702c2c3f` or `3b387355` also restores that binary's known
authorization limitations. A readable backup is not evidence that those defects
are safe for a deployment. Where the older build cannot enforce current
restrictions, keep LI stopped and recover on a corrected build. This procedure
does not promise a safe downgrade to an affected binary or authorize manual
removal of conflict metadata.

RADIUS tasks keep their specialized reconciliation,
authorization, and read-back behavior and are excluded from these generic
completeness counters.

`lc show status` exposes aggregate `li_definitions` gauges: `incomplete`,
`pull_only`, `conflicts`, `unknown_windows`, and `open_ended`. `repairs` counts
successful reconciliation repairs over the manager lifetime. Incomplete strict
candidates are included; unknown windows are distinct from complete open-ended
definitions. No metric has target, destination, or per-task labels. The same
values are available through `Manager.Stats().Definitions` and gRPC processor
status; the object is absent when LI is disabled or unavailable.

The processor logs `LI task deactivated` with the stable cause `admf`, `expired`,
or `fault`. Only expiry includes `end_time`; explicit ADMF deactivation is never
reported as implicit expiry. Definition and deactivation telemetry excludes
target values and destination details.

## X2/X3 Protocol (Binary TLV)

Content is delivered to MDF using binary TLV encoding per TS 103 221-2.
The two-byte protocol version is 0.5, encoded in network byte order as `00 05`.
The fixed PDU header is 40 bytes; conditional TLV attributes extend it.

### PDU Structure

| Offset | Field                               | Size     |
| ------ | ----------------------------------- | -------- |
| 0      | Version (`0.5`, wire bytes `00 05`) | 2 bytes  |
| 2      | Type                                | 2 bytes  |
| 4      | HeaderLen                           | 4 bytes  |
| 8      | PayloadLength                       | 4 bytes  |
| 12     | PayloadFmt                          | 2 bytes  |
| 14     | PayloadDirection                    | 2 bytes  |
| 16     | XID (UUID)                          | 16 bytes |
| 32     | CorrelationID                       | 8 bytes  |
| 40+    | Conditional Attributes (TLV)        | variable |
| ...    | Payload                             | variable |

### X2 SIP signaling

Every complete, admitted target SIP request and response is delivered as an X2
PDU with Payload Format 9 (SIP Message). This includes `100`, `180`, `183`,
redirects (`3xx`), failures (`4xx`–`6xx`), and extension request methods such as
`SERVICE`. Method classification does not control emission. The MDF reads the SIP
request/response semantics from the payload; no proprietary IRI-type or SIP-header
TLVs are added. Messages in one Call-ID share a correlation number and one X2
sequence context. Invalid or incomplete SIP is rejected before a product sequence
number is allocated. Existing task, matched-filter, generation, and delivery-type
admission still applies; `X3Only` tasks do not deliver X2.

This coverage follows [ETSI TS 102 232-5 V3.22.1, clauses 5.2.1 and
5.4](https://www.etsi.org/deliver/etsi_ts/102200_102299/10223205/03.22.01_60/ts_10223205v032201p.pdf).

For `X2Only` tasks, lippycat applies a conservative content authorization policy:
it retains SIP headers and SDP signaling (`application/sdp`) and withholds all
other message bodies, including SMS `MESSAGE` (`application/vnd.3gpp.sms`),
extension requests, multipart bodies, and body-bearing responses. Long and
compact Content-Length fields are rewritten to zero, or a zero-length field is
added if missing, so the delivered SIP remains parseable. The captured packet is
unchanged; a separate `X2andX3` task receives the original SIP message and body.

This is whole-body withholding at the X2 capture boundary, rather than the
SMS TPDU-preserving content modification specified for HI2 in clause 5.2.6.2.
The MDF must implement the applicable national HI2 policy, including the
`iRIOnlySIPMessage`/`iRIOnlyOriginalIPMMMessage` indication described in clause
5.2.6.1. lippycat does not claim those ASN.1 or SMS TPDU transformations.

**X2 conditional attributes:**

- Capture timestamp and sequence number
- Source/destination IP address and port from the actual packet sender
- Configured domain/network-function identifiers and capture node identifier
- Matched target identifier when the task has one unambiguous target

The task XID, correlation number, Payload Format, and Payload Direction are PDU
header fields. Direction remains unknown unless it can be resolved reliably.

### X3 CC Content

| Content Type | Description               |
| ------------ | ------------------------- |
| RTP Payload  | Voice/video media packets |
| DTMF         | Telephone keypad signals  |

**X3 PDU Attributes:**

- Timestamp
- Sequence Number
- RTP SSRC, Sequence, Timestamp
- RTP Payload Type
- Stream ID (for X2 correlation)
- Media Payload

### Payload Direction

X2 and X3 PDUs carry the ETSI Payload Direction (`fromTarget` / `toTarget`), which a
LEMF uses to build the two-channel audio product by pairing the two directions of a
call. It is set only for tasks with **exactly one target** — with several targets the
matched identity is ambiguous, so the direction is left `indeterminate` and the MDF
correlates by XID instead.

How it is derived:

| Target type                | Signaling (X2)                        | Media (X3)                                 |
| -------------------------- | ------------------------------------- | ------------------------------------------ |
| IP address / CIDR          | packet source and destination address | packet source and destination address      |
| SIP URI, tel URI, username | SIP `From` / `To` identity            | the call's SDP, resolved once per RTP SSRC |

For identity targets the media direction comes from the signalling of the same call:
which party of the dialog the target is, and which media endpoints each party
advertised in SDP. It is therefore `indeterminate` when that signalling was not
observed — most commonly when a task is activated **mid-call**, since the offer and
answer have already passed. Media of calls set up after activation is labelled
normally. A direction is never guessed: where the evidence is absent, the field stays
`indeterminate`.

Both legs of a relayed call (for example a target behind an IMS media gateway) are
delivered and are labelled consistently, distinguished by their stream identifier.

### Security-sensitive RTP attribution

RTP identity-filter inheritance is fail closed. The processor resolves the exact
source and destination media endpoints against the active-call registry. Identity
selection is inherited only when that lookup proves one authoritative Call-ID. If
the endpoint is unknown or is shared by multiple live calls, the packet is not
assigned to the most recently observed call and identities from every possible
owner are not combined. The inherited identity match is suppressed instead.

Packet-level IP address and CIDR targets are independent direct evidence. They are
matched against the RTP packet's source and destination addresses and remain
eligible even when call ownership is ambiguous. Thus an ambiguous RTP packet can
still be delivered to a directly matching IP/CIDR task, but it cannot enter a SIP
URI, telephone-number, username, IMSI, or IMEI task by guessed inheritance.

Call finalization is also an enforcement boundary. A shared lifecycle registry
prevents X3 encoding, reorder-buffer insertion, and delivery after BYE/CANCEL,
failure, idle/capacity cleanup, or manual finalization. Terminal Call-ID
tombstones are retained for the configured closed-call TTL (one hour by default)
and are bounded to 100,000 entries. Capacity eviction is observable. A Call-ID
seen after its tombstone expires starts a new generation; buffered content from
an older generation is never attached to it.

For tasks with multiple MDF destinations, fan-out is fail-closed but not an
atomic multicast operation. The first destination commits under the task and
call admissions acquired for the packet; each subsequent destination rechecks
those admissions before accepting the same PDU. If task or call finalization
begins during that loop, an earlier MDF may receive the PDU while later MDFs
drop it and increment the applicable finalized/stale suppression accounting.
Operators that require cross-MDF atomic delivery must provide that coordination
outside lippycat and reconcile per-destination sequence and drop metrics.

## Task Lifecycle

### Task States

| State       | Description                        |
| ----------- | ---------------------------------- |
| Pending     | Received but StartTime not reached |
| Active      | Actively intercepting traffic      |
| Suspended   | Temporarily paused                 |
| Deactivated | Explicitly stopped                 |
| Failed      | Fatal error occurred               |

`GetTaskDetails` keeps the ETSI `provisioningStatus` enumeration unchanged:
pending tasks use `awaitingProvisioning`, failed tasks use `failed`, and active,
suspended, and deactivated tasks use `complete`. No vendor-specific task-status
extension is emitted on X1.

### Explicit tombstone reactivation

Deactivation removes the task's enforcement filters but retains a tombstone for
audit and retry safety. It never becomes enforcing through startup,
reconciliation, or tombstone maintenance. Reactivation requires an explicit,
authenticated `ActivateTask` with the same protected identity described under
[X1 Error Codes](#x1-error-codes). A successful reactivation increments the
activation generation, preserves the prior deactivated task in audit history,
and installs only the replacement task's filters.

Identity comparison lasts while the tombstone is retained. Lifecycle maintenance
uses `li.ManagerConfig.TombstoneRetention`, a Go API setting with a default of
24 hours after deactivation; it is not exposed as a CLI flag. Purge runs during
maintenance rather than at an exact deadline. For persistent state, outstanding
filter cleanup, revocation obligations, or unfinished administrative work delay
removal. After purge, a same-XID activation follows first-activation rules and
does not compare against the removed identity. Generation watermarks are retained,
so it receives a newer generation and cannot authorize old-generation product.
Use a new XID for an intended identity replacement as described in
[conflict recovery](#recovering-a-narrowed-or-disarmed-task).

Provision destinations before sending the reactivation. A missing destination
or an incompatible task/destination delivery combination rejects the request
without changing the tombstone or filters. After an uncertain response, query
`GetTaskDetails`: retry the identical request only when the state is `pending`
or `active`; if it remains `deactivated`, correct the validation error and send
a new explicit activation. Treat error 100 with the retained-identity
description as an authorization/identity mismatch requiring operator review,
not as a cue to modify the target under the retained XID.

### Implicit Deactivation

When `ImplicitDeactivationAllowed=true`:

- NE may autonomously deactivate when `EndTime` is reached
- Status notification sent to ADMF via X1

When `ImplicitDeactivationAllowed=false`:

- NE ignores `EndTime`
- Only ADMF `DeactivateTask` or fatal error can end task

### Task Modification

Modifiable fields (via `ModifyTask`):

- Targets (adds/removes filter criteria)
- DestinationIDs (changes delivery endpoints)
- DeliveryType (changes X2/X3 delivery mode)
- EndTime (changes expiration)
- ImplicitDeactivationAllowed

Non-modifiable:

- XID (task identity)
- StartTime (after activation)

## ADMF Notifications

The processor sends notifications to ADMF via X1:

| Notification         | Trigger                  |
| -------------------- | ------------------------ |
| Startup              | Processor starts         |
| Shutdown             | Processor stops          |
| KeepAlive            | Periodic heartbeat       |
| TaskProgress         | Task activation progress |
| ErrorReport          | Task execution errors    |
| DeliveryNotification | X2/X3 delivery issues    |
| ImplicitDeactivation | Task auto-expired        |

Configure keepalive interval:

```bash
--li-admf-keepalive 30s  # Send keepalive every 30 seconds
--li-admf-keepalive 0    # Disable keepalive
```

## Filter Integration

LI tasks integrate with lippycat's optimized filter system:

| LI Target Type | Filter System       | Optimization                   |
| -------------- | ------------------- | ------------------------------ |
| SIP URI        | Aho-Corasick        | Pattern matching               |
| Phone Number   | PhoneNumberMatcher  | Bloom filter + suffix matching |
| IP Address     | Hash Map            | O(1) lookup                    |
| IP CIDR        | Radix/Patricia Trie | O(prefix) lookup               |

**Filter Flow:**

1. ADMF activates task via X1
2. LI Manager creates filters for each target
3. Filters pushed to hunters
4. Matching packets tagged with filter IDs
5. LI Manager correlates filter ID → XID
6. X2/X3 PDUs delivered to MDF

## Performance

### Encoding Benchmarks

| Operation       | Throughput   | Latency |
| --------------- | ------------ | ------- |
| X2 Encode (IRI) | ~500K PDUs/s | ~2µs    |
| X3 Encode (CC)  | ~1M PDUs/s   | ~1µs    |

### Delivery

| Configuration         | Throughput           |
| --------------------- | -------------------- |
| Single destination    | ~100K PDUs/s         |
| Multiple destinations | ~50K PDUs/s per dest |

Delivery uses:

- Async queue with backpressure (default: 10K items)
- Batching (default: 100 PDUs per batch)
- Connection pooling per destination

## Security

### TLS Requirements

| Interface      | Minimum TLS | Mutual TLS                                               |
| -------------- | ----------- | -------------------------------------------------------- |
| X1 Server      | TLS 1.3     | Required; `--li-x1-tls-ca` must trust the ADMF client CA |
| X1 Client      | TLS 1.2     | Required                                                 |
| X2/X3 Delivery | TLS 1.2     | Required                                                 |

### Certificate Pinning

For X2/X3 delivery, optionally pin MDF certificates:

```bash
--li-delivery-tls-pinned-cert sha256:abc123...
```

### Audit Logging

All LI operations are logged with structured fields:

- Task activations/deactivations
- Target modifications
- Delivery success/failures
- X1 requests and responses

### Delivery Telemetry

Query a processor or standalone tap through its management endpoint:

```bash
lc show status -P processor.example.com:55555 --tls-ca ca.crt
```

When LI delivery is configured, the JSON response includes `li_delivery` alongside
the separate `li_encoding` counters. The delivery object reports aggregate
`x2_enqueue_calls`, `x3_enqueue_calls`, `x2_written`, `x3_written`, `x2_dropped`,
`x3_dropped`, `retries`, and `queue_depth`. Enqueue counters count successful
asynchronous calls into the delivery client, including calls with no eligible
destinations. Written and dropped counters count destination copies: one
enqueue can fan out to several destinations, so these counters do not directly
reconcile with each other or with encoded counts.

`li_delivery.destinations` is keyed by destination UUID. Each entry includes:

| Fields                                                                                                                                  | Interpretation                                                                                                                    |
| --------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `x2_queue_depth`, `x3_queue_depth`, `x2_queue_capacity`, `x3_queue_capacity`                                                            | Current backlog and capacity for each interface; capacity is not shared between X2 and X3.                                        |
| `oldest_queued_age_ms`, `x2_oldest_age_ms`, `x3_oldest_age_ms`                                                                          | Current age of the oldest queued product, in milliseconds; use rising age to detect delay before overflow.                        |
| `x2_written`, `x3_written`, `x2_dropped`, `x3_dropped`, `retries`, `dropped_by_reason`                                                  | Cumulative delivery outcomes and retry attempts, including `queue_overflow` losses.                                               |
| `last_write_unix_ms`, `last_queue_error`                                                                                                | Last successful queued-product write timestamp and queue error; a zero timestamp means no such write has been observed.           |
| `connection_state`, `last_connection_error`, `connect_attempts`, `connect_failures`, `write_errors`, `x2_connections`, `x3_connections` | Connection state, failures, and current connections for the destination.                                                          |
| `x2_keepalive`, `x3_keepalive`                                                                                                          | Per-interface probe configuration, latest probe and ACK timestamps, ACK age, probe/ACK/timeout counts, and reconnect information. |

Written counts mean successful **local TLS writes**, not receiver acceptance of
individual products. Keepalive ACKs establish control responsiveness, not product
acknowledgement. An empty queue alone therefore does not prove end-to-end receipt.
Queue ages and depths describe current backlog; drops are cumulative loss, so
compare successive samples to identify new losses. The last connection error is
cleared on successful connect; the last queue error is cleared on successful
queued-product write.

`li_delivery.diagnostic_counters` identifies one delivery-client lifetime for enqueue calls, local write completions, terminal drops, retry attempts, dropped bytes, reason counts/bytes and uncertain-write observations. Totals and the epoch survive destination removal and client stop; a new client starts a new lifetime. Enqueue calls and destination copies keep their separate units. Removed queues are not subtracted from client totals, and queue snapshots must not be added to client totals. These diagnostics do not establish receiver acceptance, journal custody or delivery authority.

`li_delivery.destinations[...].diagnostic_counters` independently identifies each delivery queue. Reconnects and retries retain that epoch; removing and recreating a queue changes it. It qualifies queue write/drop/retry outcomes, dropped bytes and reason counts/bytes, X3 expiry and uncertain-write observations. A destination with connection information but no queue has no queue-counter metadata. For both groups, version `1` plus a nonempty `counter_epoch` qualifies measured zero and a false `counters_saturated` marker. Exact `MaxUint64` remains exact; positive overflow clamps the total and sets a sticky lower-bound marker. Missing, empty-epoch or future metadata is unavailable. Queue and in-flight bytes, capacities, reservations, oldest ages, timestamps, connection/keepalive observations and journal state remain separate; saturation cannot change expiry, authorization or resource limits.

`li_delivery.destinations[...].connection_counters` identifies the destination connection-state lifetime for published connection attempts, failures and write errors. It is independent of delivery-client and queue counters. Reconnects and endpoint updates retain this epoch; removing and recreating a destination, or creating a new manager, starts a new lifetime. A destination can expose connection counters without owning a delivery queue. Current connection counts, connection state and errors remain separate observations.

`li_delivery.destinations[...].x2_keepalive.diagnostic_counters` and the corresponding `x3_keepalive` field identify separate interface lifetimes for sent probes, accepted ACKs, timeouts, disconnects and reconnects. Replacing a TLS association retains these totals and epochs. Metadata does not imply probes are enabled; the enabled flag remains configuration. For these connection and keepalive groups, version `1` and a nonempty `counter_epoch` qualify measured zero and a false `counters_saturated` marker. Exact `MaxUint64` remains exact; positive overflow clamps counts and sets a sticky lower-bound marker. Missing, empty-epoch or future metadata is unavailable. Saturation does not suppress replacement-association accounting or change ACK validation, timeout/retry decisions, sequence handling, live connection gauges or delivery authority.

`li_encoding.diagnostic_counters` identifies process-wide encoding and lifecycle outcomes: X2/X3 encoded, error and skipped counts, missing encoders, finalized/stale X3 suppression and buffered X3 discards. `li_iri_policy.diagnostic_counters` independently identifies process-wide suppression and evaluation-error outcomes. Processor and LI-runtime replacement do not reset either group. Status JSON includes the existing policy object/rule gauges alongside its outcomes, but those gauges are not qualified by the counter metadata. Source RTP ownership/inheritance and manager provenance observations remain separate; neither group measures receiver acceptance.

`li_encoding.direction_counters` identifies the current media-direction resolver lifetime for learned media-direction verdicts and unresolved RTP observations. Cached verdicts do not become new resolutions. Clearing calls, expiry and resolver close retain cumulative totals; replacing the resolver starts a fresh epoch without resetting process-wide encoding or policy totals. Tracked-call occupancy, cache/SSRC ownership, TTLs, capacity enforcement and direction decisions remain separate. The resolver’s private capacity-refusal total shares its local diagnostics but adds no new wire scalar.

`li_delivery.x2_journal.diagnostic_counters` and `x3_journal.diagnostic_counters` identify separate successful runtime activations for existing rejection, expiry, revocation and uncertain-persistence observations. These epochs differ from durable journal identity: close retains them, while reopen starts fresh diagnostic totals and reconstructs custody gauges independently. Prepared owners before activation, failed activation and read-only/offline owners remain unqualified. Rejection/expiry/revocation totals clamp on positive overflow; uncertainty occurrences remain bounded by the existing first-fault fence. For these groups and encoding/policy/direction groups, version `1` and a nonempty `counter_epoch` qualify zero and a false `counters_saturated` marker; exact `MaxUint64` stays exact and positive overflow sets a sticky lower-bound marker. Missing, empty-epoch or future metadata is unavailable. Bytes, pending/persisted/held/replay counts and their approved/retained aliases remain exact custody gauges. Diagnostics do not change durable formats, authority, admission limits, sequence/checkpoint state, replay eligibility or fault fencing.

`li_encoding.inherited_counters` identifies one LI manager lifetime for rejected existing inherited filter occurrences. Several filters on one RTP packet can produce several refusals; this is not a unique packet-loss total. Task/filter changes, reconciliation and manager stop retain the epoch and total; a new manager starts a fresh lifetime. Process encoding, resolver and source ownership counters remain independent. Saturation does not grant inherited identity or weaken current-call provenance checks.

`li_startup_sync.diagnostic_counters`, `li_reconciliation.diagnostic_counters` and `li_definitions.diagnostic_counters` identify three further independent LI manager lifetimes. They qualify startup attempts, reconciliation attempts and suppressed warnings, and successful definition repairs respectively. A constructed manager can report qualified zero before any attempt; an empty startup state still means synchronization was not requested. Latest-attempt failures, bounded failure details, truncation counts, orphan-suppression flags and current definition gauges remain separate. Capped totals do not stop retries, change warning deduplication, confirm recovered tasks or alter definition/replay authority. Version `1` and a nonempty epoch qualify zero; exact maximum remains exact, positive overflow sets a sticky lower-bound marker, and missing, empty-epoch or future metadata remains unavailable.

The existing `RADIUS X2 counters` log reports seven private per-Processor callback/PDU outcomes: stale generations, allocation errors, encoding errors, encoded PDUs, queue acceptance, queue errors and skips. With LI enabled, `counter_version`, `counter_epoch` and `counters_saturated` qualify this constructor lifetime; allocator replacement and shutdown retain it. Literal, disabled and non-LI owners remain unqualified. These totals do not count destination copies and overlap with some process-wide encoding outcomes, so do not add the groups together. They add no management scalar and do not change correlation allocation, sequence order, task leases or queue admission.

`li_encoding.source_counters` qualifies the existing native source-attribution fields for unresolved RTP ownership, ambiguous ownership and suppressed identity inheritance. It aliases the same native capture-run epoch and known saturation marker reported by the virtual hunter; it is not another total to add. The shared marker can reflect overflow in other source diagnostics and does not identify attribution overflow specifically. One source snapshot supplies the epoch, marker and three values. Nil, remote receipt and unknown source observations remain unqualified; remote hunter attribution remains per hunter. These overlapping observations are not unique packet loss, and process, resolver and manager epochs cannot qualify them.

The LI manager’s local processing diagnostics independently qualify existing processed inputs, matched observations, lookup errors, rejected activation combinations and stale RADIUS owner references. Generic matched counts retain their input boundary; RADIUS matched counts retain their distinct admitted-task boundary, so several task matches can belong to one input. Task changes, reconciliation and stop retain this constructor lifetime. The existing manager stop log includes version, epoch and saturation metadata. Dormant legacy X2/X3 sent fields have no recording boundary and remain unqualified; neither those zeros nor processing totals establish delivery acceptance.

X1 client diagnostics have a separate constructor lifetime for eight keepalive, task, destination and NE report success/failure outcomes. Each report records its final helper result after internal retries, not every HTTP attempt; direct keepalive calls retain their existing uncounted behavior. X1 server revision classifications and limiter-cache evictions have two further independent lifetimes in their local getters; the legacy limiter tuple remains available. These private diagnostic groups add no management fields. Start/stop, reconnects and cache churn retain owners; replacing an owner starts fresh diagnostics. Checked totals clamp on positive overflow with sticky markers, while health timestamps, retry state, exact cache entries/tokens, TTLs, revision validation and warning deduplication retain their existing behavior.

Delivery-client counters are volatile and reset when a new client is constructed.
Per-destination details disappear when a destination is removed; collect them
externally if historical diagnostics are required. Zero-valued fields may be
omitted from JSON. An absent `li_delivery` means delivery telemetry is unavailable,
not that delivery has succeeded.

Snapshots are observations taken during concurrent delivery, so aggregate and
destination values can differ briefly. Keepalive timestamps describe connection
observations and may reset on reconnection; a missing ACK timestamp means no ACK
has been observed for that reported connection state.

## Troubleshooting

### X1 Server Not Starting

Check:

1. TLS certificates are valid and not expired
2. CA certificate matches ADMF client certs
3. Port is not in use
4. Processor built with `-tags li`

### X2/X3 Delivery Failures

Check:

1. Destination created via X1 `CreateDestination`
2. MDF server is reachable
3. Client certificates match MDF CA
4. Per-destination queue depth, oldest queued age, retries, and overflow drops
5. Reconnect and peer-close logs for the destination DID

Short MDF outages are buffered and flushed in interface FIFO order. With
journaling disabled, capacity pressure can evict an unclaimed oldest PDU
(`queue_overflow`); claimed heads and admissions that cannot fit are protected by
rejecting the new PDU (`capacity_rejected`). Journaled X2 rejects new admissions
instead of evicting retained product. Oversized PDUs are rejected explicitly.

### Task Not Matching

Check:

1. Task status is "Active"
2. Target format matches traffic (e.g., full SIP URI vs user only)
3. Filters pushed to hunters
4. Hunter receiving matching traffic

### Media Delivered as `indeterminate`

If CC PDUs carry no Payload Direction, the LEMF cannot pair the two audio channels
automatically. Check:

1. The task has exactly one target — direction is not set for multi-target tasks
2. The call's INVITE and its answer were intercepted; a task activated mid-call has
   no signalling to derive from
3. The signalling carried SDP (both the offer and the answer)
4. With debug logging, look for `LI media direction resolved for SSRC`; its absence
   alongside `LI media direction: SDP owner not attributable` means the SDP could not
   be attributed to a party

### Ambiguous RTP ownership or rejected late X3

These are intentional fail-closed outcomes, not evidence of packet loss. Monitor
the processor/source status counters and structured warnings:

| Signal                                                 | Increment owner and interpretation                                                                                                                                                                                                                                                           |
| ------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `rtp_ownership_unresolved` / `rtp_ownership_ambiguous` | The local source or distributed hunter increments one exceptional-outcome counter when exact-endpoint lookup cannot identify one authoritative call. `ambiguous` means multiple live calls own the evidence; `unresolved` means none does. Resolved packets do not increment either counter. |
| `identity_inheritance_suppressed`                      | The local source or distributed hunter increments once per classified media packet whose identity inheritance is denied. Direct IP/CIDR matches may still pass.                                                                                                                              |
| `inherited_provenance_rejected`                        | The LI manager increments once per inherited filter ID rejected at the LI trust boundary, including non-authoritative or mismatched Call-ID provenance.                                                                                                                                      |
| `x3_finalized_or_stale_suppressed`                     | The processor LI path increments at the admission check that rejects X3 work for a finalized or stale call generation. It is not incremented again by a downstream layer for the same rejection.                                                                                             |
| `x3_buffered_discarded`                                | The call-finalization subscriber increments by the number of queued reorder entries removed for that exact Call-ID and generation.                                                                                                                                                           |
| lifecycle tombstone capacity evictions                 | The lifecycle registry increments once for each terminal tombstone removed to enforce its bound. Sustained growth shortens effective late-content protection.                                                                                                                                |

Warnings for ambiguous ownership and rejected late X3 content are rate limited.
They use sanitized or hashed identifiers rather than raw SIP identities or Call-IDs;
use the counter deltas as the authoritative volume signal. A rising ambiguity rate
usually indicates shared SBC/media-gateway endpoints, missing SDP, or capture from
only one side of a NAT boundary. A rising finalized/stale-generation rate indicates
late capture batches, excessive reorder delay, or Call-ID reuse. Do not work around
either condition by selecting the newest candidate or merging candidate owners.

### Logs

Enable debug logging:

```bash
LOG_LEVEL=debug lc process --li-enabled ...
```

Key log fields:

- `xid`: Task identifier
- `did`: Destination identifier
- `filter_id`: Internal filter ID
- `packets_matched`: Count of matched packets

## Related Documentation

- [LI_CERTIFICATES.md](LI_CERTIFICATES.md) - Certificate management
- [SECURITY.md](SECURITY.md) - General security configuration
- [internal/pkg/li/CLAUDE.md](../internal/pkg/li/CLAUDE.md) - Architecture details

### Delivery byte limits, age and X2 persistence

Processor and tap accept the same LI delivery options. Existing deployments keep
10,000 PDUs per destination **and interface**, with no byte limit, age expiry or
journal unless configured. `--li-delivery-queue-size` remains the fallback PDU cap;
`--li-delivery-x2-queue-size` and `--li-delivery-x3-queue-size` independently override
it (zero inherits the fallback).

| Option                                 | Unit/default     | Behavior                                                            |
| -------------------------------------- | ---------------- | ------------------------------------------------------------------- |
| `--li-delivery-x2-queue-size`          | PDUs / `0`       | X2 cap per destination; zero inherits queue-size                    |
| `--li-delivery-x3-queue-size`          | PDUs / `0`       | X3 cap per destination; zero inherits queue-size                    |
| `--li-delivery-x2-queue-bytes`         | bytes / `0`      | Per-destination X2 encoded payload budget; zero disables it         |
| `--li-delivery-x3-queue-bytes`         | bytes / `0`      | Independent X3 encoded payload budget                               |
| `--li-delivery-x3-max-age`             | duration / `0`   | Maximum local X3 residence; zero disables expiry                    |
| `--li-delivery-memory-budget-bytes`    | bytes / `0`      | Reservation ceiling; requires both byte budgets when enabled        |
| `--li-delivery-x2-spool-dir`           | path / empty     | Enables the encrypted X2 journal                                    |
| `--li-delivery-x2-spool-max-bytes`     | bytes / `0`      | Required positive disk budget when journaling is enabled            |
| `--li-delivery-x2-spool-key-file`      | path / empty     | Required private file containing a raw 32-byte AES key              |
| `--li-delivery-x2-spool-key-id`        | ID / empty       | Active key ID; empty retains the original key-file-only meaning     |
| `--li-delivery-x2-spool-read-key`      | `id=path` / none | At most four prior keys, repeatable                                 |
| `--li-delivery-x2-spool-legacy-key-id` | ID / empty       | Explicit configured key for LCX2 records after an active-key change |
| `--li-delivery-x2-spool-replay-policy` | `hold`           | Recovered records remain held; `purge` explicitly discards them     |

Byte and PDU limits both apply, including claimed writes. Oversized PDUs are
rejected. X2 and X3 have independent FIFO delivery and retry workers, so an X3
outage does not reserve X2 capacity. The memory budget reserves each destination's
full configured payload capacities plus conservative queue and worker overhead;
a destination cannot borrow another destination's reservation. This is an LI
delivery reservation estimate, not a process RSS limit: packet capture, encoding,
TLS, Go runtime and other processor services need separate memory headroom.

Size each interface for **peak encoded bytes/second × desired outage seconds**,
then add headroom and a sufficient PDU cap. For example, 200,000 encoded X3
bytes/second for five minutes needs at least 60,000,000 bytes, before headroom.
Recovery throughput must exceed ongoing traffic to drain backlog.

```yaml
processor: # use tap: for standalone capture
  li:
    delivery_queue_size: 100000
    delivery_x2_queue_bytes: 67108864
    delivery_x3_queue_bytes: 83886080
    delivery_x3_max_age: 5m
    delivery_memory_budget_bytes: 4294967296
    delivery_x2_spool_dir: /var/lib/lippycat/x2
    delivery_x2_spool_max_bytes: 1073741824
    delivery_x2_spool_key_file: /etc/lippycat/x2.key
    delivery_x2_spool_replay_policy: hold
```

For these new options, environment names are
`LIPPYCAT_PROCESSOR_LI_DELIVERY_X3_MAX_AGE`,
`LIPPYCAT_TAP_LI_DELIVERY_X3_MAX_AGE`, and equivalently the uppercase underscored
option names under the matching role. Explicit flags override environment values,
which override YAML. Integer capacities are bytes, not MiB strings.

X3 age begins at first local LI admission, includes RTP reorder and retries, and
is independent of diagnostic capture timestamps. Expiry remains active during an
outage and is checked again at the transport write lock. Task/call cancellation
can close an active write. A partial or uncertain write is reported separately
from a known queue discard. A successful local write does not prove MDF receipt.
X2 does not inherit X3 expiry. X3 remains memory-only unless its independent
journal is explicitly enabled as described below.

Journal directories must be private (`0700`) and journal/key files private
(`0600`). Keep the key across restarts: losing it prevents recovery. Journal
records preserve the immutable encoded PDU, sequence and lifecycle identity.
Asynchronous enqueue acknowledges memory admission only. A crash before the
journal worker syncs can lose pending records; status separates pending from
persisted records. Full journal capacity rejects new admissions while retaining
persisted records.

Recovered X2 is **held by default**, including records whose task has ended or
whose destination was removed or replaced. Neither a reused XID nor a reused
destination UUID authorizes replay. Authorized replay is an embedding/control-plane
operation through `ReplayHeldX2` with an explicit identity reconciliation callback;
the command-line application can authorize an exact private replay manifest only after ADMF startup reconciliation.
`PurgeHeldX2` provides explicit administrative removal; the startup `purge` policy
removes recovered records. Held records remain inside the journal byte budget.
Retained sequences are reserved before new encoding. Preserve the default `hold`
policy until the controlling application can verify the original identities with
ADMF. Use the export/replay procedure below to approve recovered backlog after restart.

`lc show status` exposes encoded queue/in-flight bytes, effective per-interface
byte capacities, expired X3 counts, reason-labelled dropped bytes, and X2 journal
bytes, limit, pending/persisted/held counts, rejection count and last error.
Aggregate dropped-byte counts survive destination removal. Shutdown uses the
configured delivery drain deadline; persistent X2 retained on disk is distinct
from volatile loss. Existing status field meanings remain unchanged.

### Persistent X3 and historical delivery

Recovered X3 defaults to `--li-delivery-x3-spool-replay-policy=hold`. Use
`purge` to durably discard recovered product rather than approve delivery.

Enable X3 persistence with `--li-delivery-x3-spool-dir` and an explicit positive
`--li-delivery-x3-spool-max-bytes`. Provision an independent private raw 32-byte
key using `--li-delivery-x3-spool-key-id` and `--li-delivery-x3-spool-key-file`;
`--li-delivery-x3-spool-read-key=id=path` supplies at most four prior keys.
Filters, administrative state, X2 and X3 must use distinct actual key material.
Persistent X3 also requires a positive `--li-delivery-x3-max-age`, initialized
encrypted administrative state, an ADMF endpoint and startup reconciliation.
There is no implicit retention duration. Process and tap share these options.

Each journal owns its allocation, pending work, controls and faults independently.
Reserve enough disk for data, future terminal controls and rewrite space; encoded
payload size alone is insufficient. Capacity exhaustion rejects new product and
preserves durable backlog. A durability callback occurs only after the product's
required sequence and control evidence are durable. A partial or uncertain
storage operation blocks admission and does not make its product sendable.

Normal protocol completion, idle timeout and capacity eviction close capture and
drain content accepted before closure. That content remains eligible only until
its original deadline and only while its exact task/destination authorization
remains valid. Explicit cancellation, task withdrawal/expiry or relevant changes,
and destination removal/replacement revoke it. Late packets cannot reopen a
completed incarnation. Memory-only X3 retains its existing call-end cancellation.

After restart, X3 is held and its call incarnations are historical. Export exact
identities with `--li-delivery-x3-spool-export-manifest=/secure/held-x3.json` and
review a separate private approval file. Pass the reviewed version-2 file through
`--li-delivery-x3-spool-replay-manifest=/secure/approved-x3.json` on a reconciled
startup. Approval binds journal, record/content, administrative-state incarnation,
task/destination generations, call or non-call provenance and original timestamps
and deadline. Current ADMF-confirmed unchanged activation, exact destination and
unexpired authorization are still required. No approval file alone authorizes
delivery. An unapproved FIFO head cannot be skipped; expiry and revocation remain
active even while the MDF is disconnected or approval is absent.

Keep the stopped journal, its controls/checkpoints/usage history and administrative
state together in a consistent backup, with keys separately controlled. A coherent
old backup can roll back state; storage authentication is not trusted rollback
detection. Reconcile with current ADMF before replay and retain every key needed
by historical objects and required backups. Local TLS write completion does not
prove MDF receipt; an interrupted write or completion checkpoint can cause a
duplicate delivery of the original encoded bytes and sequence.

### Approving held X2 from the command line

Start with the usual spool/key configuration and
`--li-delivery-x2-spool-export-manifest=/secure/held-x2.json`. The export is a
private JSON identity manifest, bounded to 10,000 records per export. Keep it
outside the journal directory. Review its exact record IDs, XIDs, destination
UUIDs and lifecycle generations against ADMF authorization, retaining only the
records approved for delivery in a separate private file.

On the next startup, pass
`--li-delivery-x2-spool-replay-manifest=/secure/approved-x2.json`, together with
`--li-state-file`, ADMF endpoint and enabled startup synchronization. Replay needs
both exact manifest identity and current reconciled authorization; UUID equality
alone does not suffice. Export and approval paths must differ. Records not
approved remain held and consume journal capacity. Because held product precedes
live X2, live journal admissions for that destination are rejected until held records are
reconciled or explicitly purged; other destinations remain independent. When more than 10,000 records are held, repeat the bounded
export/approval procedure after each approved group drains.

The LI state file retains per-XID generation watermarks after task expiry and
cleanup, so its metadata grows with historical XIDs. Keep this state with the X2
journal; deleting or restoring it independently can erase the identities needed
to distinguish old product from a later activation of the same XID.
Task generations and destination identities are checkpointed before the changed
delivery becomes eligible. Failure of that identity checkpoint prevents publishing
the change.

A manifest has this versioned shape (use exported values):

```json
{
  "version": 1,
  "records": [
    {
      "id": 123,
      "xid": "00000000-0000-0000-0000-000000000001",
      "did": "00000000-0000-0000-0000-000000000002",
      "task_generation": 8,
      "destination_generation": 9
    }
  ]
}
```

Managed memory reservations include a 16 MiB shared RTP reorder allowance,
per-destination payload/owner reservations, one shared incoming-payload allowance
equal to the larger X2/X3 byte limit, and bounded journal index, pending
operation, recovery and encryption working memory. Journal working memory is
reserved conservatively even when the current journal is empty. Status exposes
`memory_budget_bytes`, `reserved_memory_bytes` and `x3_max_age_ms`; aggregate
reason counters and `first_dropped_unix_ms` remain available after destination
removal. These reservations cover managed LI delivery/reorder allocations and do
not bound total process RSS.

Each segmented journal reserves 2,824 MiB for its bounded index, recovery,
encryption, pending work and replay/approval structures. Two segmented journals
therefore require at least 5,648 MiB of managed reservation before queue, reorder
and authorization allowances. This is a conservative admission ceiling rather
than an eager allocation or measured RSS; size an explicit memory budget for all
configured destinations and leave separate headroom for other processor services.

The incoming-payload allowance covers admission while existing queues are full.
Explicit memory budgets sized exactly to older reservation totals may need to
increase by the larger interface byte limit before startup accepts them.

`uncertain_writes` and `uncertain_bytes` count transport attempts whose remote
acceptance is unknown, including attempts later retried successfully. They are
separate from terminal drop counters: a retry can duplicate bytes accepted by MDF
before the connection failed. No exactly-once remote receipt is implied.

Journal sequence high-water marks survive successful delivery and product purge,
so sequence continuity also covers a restart after the backlog has drained.
Sequence contexts consume a bounded journal budget; exhausting that metadata
capacity fails closed rather than forgetting previously used sequence values.

`queue_bytes` counts logical encoded destination copies; `physical_queue_bytes`
counts the shared encoded payload allocation once while any destination retains
it. Per-destination budgets still charge each copy independently.

ShutdownTimeout bounds the eligible delivery drain and transport cancellation.
The journal then checkpoints and joins its filesystem worker on a functioning
local filesystem. A filesystem syscall stuck in the kernel cannot be forcibly
cancelled by this deadline; a failed or unresponsive storage device can delay
shutdown. Pending records are not durability acknowledgements.

`x2_journal.replay_pending` counts held records already authorized but awaiting
memory capacity for replay; remaining held records still need authorization.
`x2_journal.uncertain` counts records possibly durable after a later checkpoint
failure. Programmatic persistent X2 producers must supply nonzero task activation
generation through `SendX2WithMetadata`; built-in processor/tap producers do so.
Journal file budgets charge filesystem block-rounded allocations and reserve
fault/checkpoint metadata; directory, inode and filesystem journal overhead need
separate disk headroom. Sequence identity fields are bounded to 512 combined bytes.

## Central task selection and capture-source export

Set root-level `li.task_filter_distribution_scope: local_only` (default `distributed`) on the LI processor or tap to retain task-created identity filters and their derived selectors centrally, including after modification and recovery. The equivalent flag is `--li-task-filter-distribution-scope local_only`. Administrative queries retain their authorized visibility; hunter filters, signed policies and media rules omit private patterns and guessable selector digests.

Central selection exports a separate signed `MEDIA` grant with an opaque reference/revision, issuer, source/domain scope and finite validity. A hunter needs both that grant and the exact current authenticated media rule, including the call incarnation and unambiguous RTP/RTCP endpoints. A grant ID alone, a kernel endpoint hit or an empty filter list does not authorize capture. Media-only grants do not authorize SIP or arbitrary UDP. Initial SIP must arrive through an independently authorized observation path, such as trusted tap-local capture; remote hunters can use `signalling_policy: none` with `media_policy: processor`. LI-owned capture still rejects `signalling_policy: all`.

Grant-bearing signed policies use protocol version 2; ordinary filter policies retain version 1 and historical version-1 evidence remains readable. Upgrade participating peers before enabling grant-based capture. Unsupported peers fail explicitly and never fall back to distributing private patterns. Packets retain the original signed policy and exact signed media-rule proof; historical replay checks capture-time authority and current delivery authorization without renewing capture rules.

See [the tap and remote-hunter example](DISTRIBUTED_MEDIA.md#li-central-task-selection)
for explicit source IDs, domain mappings and trusted initial SIP. Grant-based
capture requires the LI-owned signed-policy, verified mTLS, encrypted raw/policy
storage and reliable forwarding profile; source mappings alone grant no authority.

Enable root-level `li.delivery.capture_source_metadata: true` or `--li-delivery-capture-source-metadata` only when every configured MDF destination is intended to consume the private extension. The default is `false`, preserving existing wire output. New enabled products require actual nonempty node and interface/source identifiers before sequence allocation. Capture time keeps its existing timestamp field and missing-time behavior; unknown observation domains remain distinct from known domain zero.

The extension uses the existing `AttrProprietary` container with the owner envelope required by TS 103 221-2 §5.3.5. The value begins with one unsigned byte containing owner length `9` (`0x09`), followed by the ASCII owner `lippy.cat`, without a NUL terminator. The owner is a fixed lowercase hostname whose labels follow RFC 1123. The owner-defined body carries one-byte source subtype `1`, version `2` and flags (bit zero means domain known), followed by node length, interface length, domain, node and interface. Both lengths are big-endian unsigned 16-bit values, domain is unsigned 32-bit, and identifiers are UTF-8 with a 4096-byte bound each. Unknown domain uses zero; the existing unsigned 16-bit TLV length bound still applies.

`x2x3.DecodeProductCaptureSource` reports unavailable for an absent attribute, an empty, truncated or invalid hostname owner, an unrelated owner, or an unknown subtype. A matching owner without a subtype is an error. For source subtype `1`, unsupported versions, invalid flags, lengths, UTF-8, trailing bytes and duplicate capture-source attributes are rejected. PDU and TLV boundary validation remains strict even when the owner is ignored. SIP X2, RTP X3 and the RADIUS source adapter use the same extension; RADIUS has no observation-domain fact and exports it as unknown.

The initial draft format (`lippycat.capture_source` plus NUL, subtype `1`, version `1`) is no longer emitted or decoded as capture-source metadata. Journal recovery and approved replay preserve already encoded bytes unchanged, so existing draft-format records remain in that format when replayed.

The configured processor/tap identity continues to define delivery context and sequencing. Capture-source changes do not enter the sequence key. The attribute is frozen before deferred RTP ordering and destination fan-out; destinations receive the same encoded source bytes and sequence. Journals retain the exact encoded product through recovery and approved replay. Enabling the setting never synthesizes source metadata into already encoded legacy records, and existing task, expiry, revocation and replay checks remain required.
