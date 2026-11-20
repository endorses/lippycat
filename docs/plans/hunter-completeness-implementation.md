# Hunter completeness implementation plan

Date: 2026-10-30

Status: In progress; configuration, selection, capture, pacing, transport-policy, local scope and hunter ownership increments verified

Branch: `main`

Assessment baseline: `e774552d59df33c6c09bf02fdb505c020214637e`

Research: [Hunter completeness assessment](../research/hunter-completeness-assessment.md)

## Objective and scope

Complete the hunter's capture, selection, analysis, transport, durability and
diagnostic behavior using its existing architecture. Deliver usable live packet
capture first, then complete the additional guarantees of reliable packets,
protocol events, shared policy, individual analyzers and offline replay. Keep
existing SIP/media negotiation, SMS, ECH, RADIUS, SSH, DNS notices, custody,
private storage and failover implementations; extend their missing boundaries.

This document plans implementation. Creating it does not complete any runtime
task or establish executed behavior. Every task starts unchecked. During
implementation, verify each task before checking it off, record concrete evidence
in this file, format the affected files, and commit the implementation and plan
updates together. Use meaningful filenames describing their responsibility.

Include corresponding processor changes where a wire or storage boundary needs
both peers. Implement applicable capture, analysis, policy, resource and diagnostic
behavior in tap through shared components. Tap's local path remains free of an
artificial hunter-to-local-processor gRPC hop. Preserve sniff/watch behavior where
shared capture or parser code changes.

No runtime rewrite, processor clustering, analysis-state replication, simultaneous
multi-destination capture or automatic failback is included. Do not add throughput,
CPU/RSS, soak or restart-performance gates. Enforce configured resource limits,
cryptographic bounds, authorization, expiry and durability as correctness rules.
Timing defaults below are configurable behavior, not performance qualifications.

## Delivery sequence and dependencies

| Phase | Deliverable                                                                  | Dependencies                                      |
| ----- | ---------------------------------------------------------------------------- | ------------------------------------------------- |
| 0     | Reconciled implementation inventory and compatibility decisions              | Assessment                                        |
| 1     | Deterministic configuration, early security checks and API-key client        | 0                                                 |
| 2     | Shared observation identity, clocks, ownership and accounting interfaces     | 0; typed settings from 1                          |
| 3     | Coherent policy publication, continuous selection and final authority checks | 1–2                                               |
| 4     | All-source live activation, complete link identity and transform provenance  | 1–2; policy boundary from 3                       |
| 5     | Producer-wide resource bounds and reconstruction correctness                 | 2–4                                               |
| 6     | Common bounded shutdown and capture-lifetime reconnect behavior              | 2–4; extend joins as later workers are added      |
| 7     | Sender readiness, strict raw/event controls and persistent flow control      | 1–3, 6                                            |
| 8     | Destination-bound durable recovery and persistent access state               | 2–3, 7; migration decisions from 0                |
| 9     | Canonical signed-wire validation and coordinated compatibility               | 0, 3, 7–8                                         |
| 10    | Stream-aware selection and complete protocol integration                     | 2–5, 7; applicable wire work from 9               |
| 11    | Bounded hunter offline sources and replay lifecycle                          | 1–6, 10; applicable delivery work from 7–9        |
| 12    | Complete telemetry, availability and fault-aware health                      | Interfaces from 2; instrumentation alongside 3–11 |
| 13    | Integrated qualification, documentation and release evidence                 | Implemented scope from 1–12                       |

The sequence describes shared prerequisites, not a requirement to postpone a
focused fix until every earlier optional feature is complete. Configuration
errors, capture activation, policy, resource enforcement and shutdown fixes can
ship with their own checks. Optional profiles need their own completed dependency
set and qualification; incomplete reliable/event/offline work must remain visibly
unsupported rather than silently downgrade another mode.

## Invariants throughout implementation

- [ ] Preserve original captured bytes, lengths, time and source identity; identify derived representations separately and count an original observation once.
- [ ] Keep local and remote capture restrictions conjunctive, remote BPF branches disjunctive within that family, and application selection independent of capture admission.
- [ ] Make each selection decision use one effective immutable policy; neither scheduling hints nor media candidates grant output authority.
- [ ] Never revive historical selection by reusing an ID, re-adding a predicate, changing an endpoint or relabeling a producer.
- [ ] Preserve all directly matching IDs and distinguish inherited evidence; ambiguity must not assign arbitrary ownership or suppress an independent direct match.
- [ ] Keep durable identity/content checks, commit-before-retirement, exact loss coverage, exclusive ownership and uncertainty barriers intact.
- [ ] Keep all enabled state finite within its declared scope; workers, interfaces and observation domains share producer-wide reservations where limits are aggregate.
- [ ] Retire each queue/payload reservation exactly once and keep policy rejection, kernel loss, packet loss and event loss distinguishable.
- [ ] Maintain one active sender/control generation per route; cancelled or stale owners cannot mutate a replacement or outlive store ownership.
- [ ] Preserve tap parity and build-tag isolation; optional LI, CUDA and live privileges must not become prerequisites for ordinary operation.

These checklist items are verified during the affected phases and at integration;
they are not assertions that the baseline already satisfies every invariant.

## Phase 0 — Reconcile the baseline and define upgrade boundaries

Primary files: [assessment](../research/hunter-completeness-assessment.md),
[hunter runtime](../../internal/pkg/hunter/hunter.go),
[protocol catalog](../../internal/pkg/protocolcatalog/catalog.go),
[failover plan](hunter-processor-failover.md), and
[event transport plan](structured-protocol-event-transport-and-tui.md).

- [x] Recheck only findings affected by changes since the recorded baseline; attach fixes already present to their tests rather than reimplementing them.
- [x] Inventory generic hunt and each protocol command, packet/event delivery modes, local/processor/shared policy ownership, supported backends/link formats and build tags.
- [x] Record a capability matrix distinguishing implemented runtime behavior, command wiring, negotiated support and executed tests. Keep advanced SIP/media, SMS, ECH, RADIUS, SSH and DNS notices credited where already implemented.
- [x] Identify consumers of shared capture/parser/policy APIs in tap, sniff, watch and processor so each change has an explicit integration owner.
- [ ] Define upgrade behavior for changed defaults, ordinary queued selection proofs, legacy destination-less event spools, receipt/media signing inputs and producer identity. Record old/new peer and retained-data compatibility in this plan before changing a format.
- [ ] Define reusable deterministic fixtures and observation barriers for configuration, publication, queue admission, actual send, durable receipt, final loss and shutdown. Reuse current test helpers and captures.
- [ ] Check the latest stable release of any dependency/tool actually added or updated during implementation; retain an older version only for a recorded compatibility reason. Inspect applicable CI notices without introducing unrelated upgrades.

Exit evidence: the affected call sites and storage/wire transitions are named,
with compatibility outcomes and a bounded test list for each. No whole-project
rewrite is required to make progress.

### Reconciled inventory and integration ownership

The implementation began at the assessment's exact baseline. The command and
capability inventory below follows the protocol catalog and actual constructors;
existing test coverage does not imply every remaining boundary is complete.

| Command/capability | Current wiring                                                                                 | Existing evidence / remaining scope                                                                  |
| ------------------ | ---------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| Generic hunt       | Shared capture, application filtering, packet/event runtime; optional GPU and disk settings    | Command configuration/runtime tests; activation and resource work remains                            |
| DNS                | Port/query capture restrictions, domain selection and optional notices                         | `dns_notice_path_test.go`; legacy stream/correlation consolidation remains                           |
| TLS/ECH            | SNI/fingerprint matcher and event TLS/ECH observations                                         | `eventanalysis/ech_test.go`; complete-field selection/fingerprint hardening remains                  |
| HTTP               | Packet-local command processor; remote HTTP branches and HTTPS side products remain incomplete | CLI/configuration coverage; phase 10 owns framing and capability completion                          |
| Email              | SMTP stream factory even when IMAP/POP3/all is requested                                       | CLI/configuration coverage; phase 10 owns protocol wiring/transactions                               |
| RADIUS             | Dedicated configuration into common typed selection/forwarding; capture-owned reconnect state  | Production-path reconnect, source-boundary, ambiguity and current-policy tests                       |
| VoIP/SMS           | SIP assembler, call/media tracker, selection proofs and bounded multipart machinery            | Admission/negotiation/retirement and `hunter_sms_test.go`; shared scope/lifetime integration remains |
| SSH                | Common event runtime with negotiated SSH/HASSH; no dedicated hunter command                    | `ssh_path_test.go`; common overlap/scope work remains                                                |
| Packet delivery    | Default best effort, optional reliable raw with destination and signed receipts                | Reliable integration and new raw-control tests; pacing/readiness/destination-access tasks remain     |
| Event delivery     | API 1 / semantic revision 1, explicit reliable/memory-only negotiation and configured fallback | Negotiation/eventforwarding suites; destination binding, pacing and paused loss progress remain      |
| Build/backend      | Hunt in `hunter`/`all`; libpcap live sources; CUDA opt-in stub/implementation separation       | Root smoke tests across six variants; cooked-v2/offline integration remains                          |

Responsibility stays with the existing owners: `cmdutil` owns root discovery;
`cmd/hunt` resolves hunter options; `hunter/connection` attaches transport-wide
credentials; `hunter/filtering` and the shared application matcher own policy;
`capture`/`pipeline` own source representations and reservations; shared analyzers
serve hunter plus processor/tap/sniff/watch consumers; processor ingress verifies
wire products. Tap uses these local components without local hunter gRPC.

### Compatibility decisions for the first increment

| Boundary                 | Implemented decision                                                                                                                                                                                        |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Config loading           | First existing exact YAML path under effective-account home; selected errors are fatal; explicit paths exclusive; no file-format change                                                                     |
| API keys                 | Optional additive setting; explicit empty/null/type-invalid settings rejected; flag > documented environment > selected file; TLS required; existing TLS 1.3 and reliable mTLS preserved                    |
| Local selection evidence | Fresh opaque process-local lifetime per new/reintroduced predicate; equivalent continuous renewal preserves evidence; no durable proof/schema migration introduced                                          |
| Event offer history      | Additive manifest/journal `offered_batch_sequence`; missing legacy field reads as zero, so replay proves fresh offers before ACK; identity/content remain unchanged                                         |
| Event downgrade          | Older senders may discard additive offer history, requiring conservative replay on a later upgrade; they cannot claim the new future-ACK protection                                                         |
| Raw controls             | Pointer presence distinguishes absent flow from explicit zero/CONTINUE; control-only and signed-zero readiness supported; receipt-only retains flow; ordinary ACK accepts zero or exact signed receipt echo |
| Signing/dependencies     | Signed byte inputs, signing authorities and dependency versions unchanged in this increment                                                                                                                 |

Destination-less event migration, durable selection provenance, new signing
formats and changed defaults remain open under their owning phases. No endpoint
or current configuration is used to invent historical destination authority.

### Compatibility decisions for the capture and pacing increment

| Boundary                  | Implemented decision                                                                                                                                                                                                                                                                                                                                                                                                          |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Integer resource settings | Explicit flag > documented environment > selected YAML > default; CLI/environment and YAML string counts require unsigned decimal digits; native YAML values must be integers, with fractions and booleans rejected. Existing nonpositive kernel-buffer sentinel still selects 16 MiB; queue zero still selects 1,000 batches. Library-omitted batch size now resolves to 64; explicitly requested CLI/YAML zero is rejected. |
| Source presence           | The selected file is decoded from one byte snapshot; null presence survives bound defaults. Valid explicit flag/environment overrides can replace an invalid lower-priority leaf. General alias merging and non-count typing remain open.                                                                                                                                                                                     |
| SLOW behavior             | Configurable 100 ms default replaces the former internal 25 ms default. Admission deadlines use elapsed time and survive route reconnects; no wire/schema or durable-format change.                                                                                                                                                                                                                                           |
| Capture startup           | Ordinary sources now use coordinated readiness and rollback. Selected-source failures return a sanitized typed cause before capture is reported ready; existing void shared APIs remain available. Blocked backend openers do not yet have bounded cancellation.                                                                                                                                                              |
| Attribution               | Overlapping addresses, normalized phone suffixes and duplicate fingerprint predicates retain every matching ID. Existing boolean matching APIs remain available; additional IDs are additive attribution, without changing captured bytes.                                                                                                                                                                                    |
| Registration identity     | A nonempty assignment differing from the configured hunter ID is rejected before policy or readiness publication. Legacy omitted assignment retains the requested identity; retained work is never renamed.                                                                                                                                                                                                                   |
| Repeated raw receipts     | Exact repeats of the most recent committed batch and loss receipts in the same stream are harmless and add no custody progress. The bounded in-memory cache does not establish acceptance of arbitrary earlier receipts or restored history.                                                                                                                                                                                  |

Supplied live backend interface indices also survive ordinary/derived views,
wire adapters and hunter/tap conversion. Replay interface IDs stay file-scoped;
absent indices stay unknown. Link encoding and durable formats are unchanged;
cooked-v2 support remains open.

### Compatibility decisions for effective policy and capture records

| Boundary                       | Implemented decision                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Empty application selection    | Hunter and tap default to `deny`. Existing unrestricted deployments must explicitly select `--no-filter-policy allow` or the corresponding command configuration/environment setting. BPF remains a capture restriction and supplies no application match ID.                                                                                                                                                                                                              |
| Effective policy               | Disabled and differently targeted rules remain desired state but cannot select or contribute to active counts. Eligibility uses the actual source ID; an unknown source cannot inherit targeted rules. Identical duplicate definitions collapse; conflicting IDs, malformed active rules and unsupported active families reject the candidate.                                                                                                                             |
| Capability advertisement       | Advertise the intersection of the configured catalog and the installed capture/application path. An explicitly empty catalog stays empty. Previously advertised but unimplemented HTTP/CALL_ID/CODEC branches no longer appear supported. Existing stream-aware HTTP work remains open.                                                                                                                                                                                    |
| Selection continuity           | Target changes affecting other sources and nonpredicate description/revision/scope changes preserve an eligible continuous predicate. Disabling, removing, changing or retargeting away revokes that predicate's old evidence permanently.                                                                                                                                                                                                                                 |
| Live snaplen                   | Hunter and tap request 262,144 bytes by default; explicit requests accept 1–1,048,576 bytes and require exact backend activation. Other shared capture consumers keep their existing default when no request is supplied. Immutable test/file sources retain their headers when no live request is supplied.                                                                                                                                                               |
| PCAP output                    | New files use standard nanosecond-resolution PCAP and an output header capacity of `MaxUint32`, preserving larger complete captures without introducing a new packet-size admission limit. Explicit writer snaplen bounds still apply. Validate captured/original lengths and unsigned 32-bit timestamp seconds before writing and preserve supplied metadata; bytes-only legacy writer callers retain their complete-record interpretation. Existing files are unchanged. |
| Remaining publication boundary | Validation precedes matcher/capture/count mutation, but complete off-path backend construction and atomic rollback across matcher and live capture publication remain open. No signed wire or durable record format changes in this increment.                                                                                                                                                                                                                             |

The resource resolver covers the documented YAML application path. Untracked
direct `viper.ReadConfig` callers do not acquire selected-file null provenance;
JSON numeric normalization and the full leaf-level alias/object-shape contract
remain part of phase 1. Broader capture scope and original/derived representation
work remain part of phases 2 and 4.

## Phase 1 — Resolve configuration and security before side effects

Primary files: [root variants](../../cmd/root_hunter.go),
[hunt settings](../../cmd/hunt/config.go),
[configuration helpers](../../internal/pkg/cmdutil/config.go),
[event settings](../../internal/pkg/eventconfig/config.go),
[policy settings](../../internal/pkg/filterpolicy/config.go),
[TLS utilities](../../internal/pkg/tlsutil/tlsutil.go), and
[connection manager](../../internal/pkg/hunter/connection/manager.go).

- [x] Centralize file discovery across applicable root variants: explicit path selects only that file; automatic discovery selects the first existing supported path under the effective user's home. Fail selected-file read/parse errors and distinguish them from no automatic file.
- [ ] Resolve explicit CLI, documented environment, selected-file and default values in that order. Preserve explicit false/zero; do not let parser defaults override supplied values.
- [ ] Bind documented `LIPPYCAT_` variables consistently, including dotted-key translation and packet/SIP/batch/kernel resource settings. Parse unsigned decimal counts, strict booleans, explicit-unit durations and typed list values without permissive coercion.
- [x] Resolve packet/SIP capacities, batch size/queue/timeout, SLOW interval, disk size and kernel buffer through strict integer surfaces with documented environment bindings; reject invalid ranges and checked allocation/duration/byte overflow before hunter allocation. Keep broader configuration typing and aliases open below.
- [x] Resolve hunter empty-selection policy and hunter/tap live snaplen through their CLI/environment/configuration surfaces, with documented defaults and strict rejection of invalid explicit values before capture allocation.
- [x] Resolve hunter event-spool age strictly as changed duration flag, canonical environment, normalized selected file and 24-hour default; preserve explicit zero unlimited retention and reject malformed/negative/overflowing or wrongly typed selected values before debug, store or capture startup.
- [x] Resolve all six raw-packet spool resource settings from canonical environment, normalized selected-file and existing defaults; reject malformed explicit values and inapplicable best-effort controls before persistent ownership while retaining capture/security validation priority.
- [x] Resolve all 21 existing shared hunter inventory, DHCP/NTP, SSH and DNS analysis controls through strict CLI/canonical environment/selected YAML/default selection; preserve empty CIDR semantics, reject conflicting dedicated DNS ports and validate an owned policy before debug setup.
- [x] Resolve the independent hunter forwarding queue payload budget as positive canonical environment/YAML bytes before startup effects, preserving typed omission and the existing capture-input scope.
- [x] Resolve `tap.forwarding_payload_bytes` and its exact environment spelling as a positive uint64 before runtime effects, with environment precedence, typed-zero default and no dedicated flag.
- [x] Resolve tap packet/SIP capacities, batch size/timeout and the shared kernel buffer from strict decimal CLI/environment/native YAML/defaults; check duration/native allocation arithmetic before startup effects and preserve existing zero/default sentinels.
- [x] Validate native local-source capacities/cache size and timeout before allocation through a checked constructor; return the same early error from dormant legacy owners instead of panicking on negative or overflowing capacity.
- [x] Reject negative event-spool age in direct hunter construction and spool opening before persistent ownership or filesystem effects; preserve existing zero, deadline and recovery semantics.
- [x] Resolve hunter event-spool byte capacity as an unsigned 64-bit count through explicit CLI, canonical environment, normalized selected file and the 1 GiB default; preserve explicit zero unlimited and reject malformed selected values before debug, store or capture startup.
- [x] Resolve common hunter capture/ESP, disk overflow, event fallback, debug access and DNS-notice/inventory/SSH switches as strict booleans with explicit-false precedence and typed runtime projection; preserve their established defaults and make inherited disk overflow functional in each protocol hunter.
- [x] Resolve common hunter identity, interface lists, base BPF, TLS paths, debug address and packet/event mode/profile strings into an owned candidate before debug or protocol setup. Use that same candidate for each command's base-BPF composition and checked runtime configuration.
- [x] Merge complementary root/hunter alias leaves for `voip`, `events`, `packets` and `filter_policy`; accept identical duplicates and reject conflicting values or object/scalar shapes at one priority. Keep shared `http` and hunter selection `hunter.http` distinct.
- [x] Normalize those aliases within the selected file before runtime settings are consumed, preserving typed duplicates, explicit false/zero/null leaves, snapshot identity and higher-priority overrides. Document the file-only boundary separately from environment alias handling.
- [ ] Validate all resolved types, ranges, cross-field relationships, duration/byte multiplication and allocation overflow before capture, stores or retry loops. Reject negative batch capacity as an error instead of allowing a channel-allocation panic.
- [x] Validate interface/backend selection and TLS roots/client certificate-key pairs early. Normalize the production boolean case-insensitively and reject insecure production combinations before activation.
- [x] Resolve the role's `insecure`, hunter/watch `tls.skip_verify` and tap/processor `tls.client_auth` switches with strict boolean input and explicit-false precedence. Preserve compatible root `insecure` file fallback without letting generic getters mask the role's canonical setting.
- [x] Reject malformed production mode at hunt/tap/process/watch CLI preflight and hunter/processor library construction; enforce the existing production TLS/mTLS rules before their debug listeners, capture, stores or output initialization. Keep the broader direct-client egress audit separate.
- [x] Apply the same production plaintext/verification policy to typed gRPC management, remote-capture and processor routing clients before dial, registration mutation, pool/callback access or recovered-event store initialization; recheck reconnect paths without imposing a new client-certificate requirement.
- [x] Preserve verified TLS/mTLS for reliable raw delivery and the current TLS 1.3 floor. Record and test any explicit verified TLS 1.2 interoperability decision before changing the supported security policy; never weaken it automatically to connect a peer.
- [x] Add a hunter API-key setting with 1–4,096 printable ASCII bytes; redact before formatting errors and attach `x-api-key` to registration, heartbeat, filters, policy/media controls, packet/event streams and reconnect RPCs. Keep credential use within the required transport policy.
- [ ] Expose requested/effective values, units, scope and active/inapplicable/unsupported status in configuration diagnostics without secrets.
- [ ] Introduce new settings with their owning implementation phases; until functional, reject explicit requests instead of exposing accepted but ineffective flags.

Unsigned event-spool byte compatibility decision before implementation:
`hunter.events.spool.max_bytes` retains its existing 1 GiB default and full
unsigned 64-bit range; explicit zero remains unlimited logical spool capacity.
Resolve changed CLI, canonical `LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_BYTES`, normalized
selected-file value, then default. The root `events` spelling remains a file
alias only. Preserve the `uint64` flag/help surface, but require decimal digit
text before pflag can interpret signs or base prefixes. Valid higher-priority
values override invalid lower-priority leaves; an invalid selected value fails
before debug listeners, stores or capture. Do not change spool accounting,
retention, persisted payloads or other roles' configuration behavior.

Common hunter boolean compatibility decision before implementation: accept
native booleans and case-insensitive complete `true`/`false` text, preserving
bare boolean flags, explicit false and existing defaults. Resolve changed CLI,
the documented full-key `LIPPYCAT_` environment variable, selected file, then
default; empty environment, numeric/abbreviated text, whitespace, null and
collections fail before debug/capture/store startup. Keep shared capture YAML
keys `promiscuous`, `esp_null` and `esp_heuristic`, and shared event-analysis keys
under `events`; the normalized hunter/root event file aliases do not introduce
environment aliases. Carry typed shared capture booleans in the activation's
owned configuration, and project event-analysis switches into its snapshot so
permissive getters cannot reinterpret mixed-case input. Extend the common disk
overflow wiring to all protocol hunters instead of silently ignoring their
inherited flag; reliable raw delivery retains its existing overflow rejection.
Resolve the disk directory as changed CLI, canonical environment, selected file
and existing `/var/tmp/lippycat-buffer` default; reject non-string, empty and NUL
paths before startup. This also removes the old unchanged-flag-default override
of a selected file's directory.
Do not change other command roles, protocol-local switches, CUDA-only options,
capture limits, durable formats or selection authority in this increment.

Common string/list compatibility decision before implementation: use changed CLI,
exact full-key `LIPPYCAT_` environment, typed selected file and existing defaults.
Scalar values must be strings without NUL; explicit empty ID/BPF/TLS/debug values
remain selected, with empty ID resolving to hostname for the checked runtime.
Preserve existing empty enum/profile aliases and case/hyphen normalization, then
validate the resulting domain. Packet receipt scope retains its existing
case-sensitive domain and empty receiver default when reliable. Null, boolean,
numeric and collection values must not become strings or omitted defaults.
Canonical `hunter.id` and the legacy `hunter.hunter_id` file spelling merge at
one file priority: identical typed duplicates are accepted, conflicts rejected.
The deprecated CLI alias remains usable; both CLI spellings together fail before
debug startup, and no legacy environment alias is added.

Interface CLI values retain the repeated/comma-separated StringSlice surface;
the exact environment variable uses one RFC 4180 CSV record, and YAML requires a
native list of strings. An explicit empty list is invalid; `any` is an ordinary
chosen value, not an omission sentinel. Return owned ordered names, expand the
existing comma-joined entry spelling once, preserve exact spaces/order/duplicates
and reject empty, NUL, invalid UTF-8 or unrepresentable observation identifiers.
Capture and media admission use the same normalized names without re-splitting
or hostname/device inference. This does not add interface discovery privileges,
change file-source semantics, mutate raw Viper input, alter wire/durable formats
or introduce performance gates.

### Behavior settings to implement

| Setting                                      | Default / accepted behavior                                                    | Owning phase |
| -------------------------------------------- | ------------------------------------------------------------------------------ | ------------ |
| `hunter.no_filter_policy`                    | `deny`; explicit `allow` remains available within capture and authority bounds | 3            |
| `hunter.capture.snaplen` / `--snaplen`       | 262,144 bytes; range 1–1,048,576                                               | 4            |
| `hunter.capture_payload_bytes`               | 67,108,864 retained input bytes; regular share `floor(3 × total / 4)`          | 5            |
| `hunter.sip_priority.cleartext_ports`        | `["5060"]`; owned decimal-string list, explicit empty disables port matching   | 5            |
| `hunter.sip_priority.port_hints`             | `false`; explicit cleartext configured-port hints                              | 5            |
| `hunter.sip_priority.partial_prefix_hints`   | `false`; optional packet-local TCP prefix hint                                 | 5            |
| `hunter.sip_priority.promotion_max_flows`    | 4,096 producer-wide bidirectional promotions                                   | 5            |
| `hunter.sip_priority.promotion_idle_timeout` | `120s`; positive duration                                                      | 5            |
| `hunter.shutdown_drain_timeout_ms`           | 5,000 ms; positive, no greater than total                                      | 6            |
| `hunter.shutdown_timeout_ms`                 | 10,000 ms; positive total budget                                               | 6            |
| `hunter.slow_interval_ms`                    | 100 ms between actual data admissions while SLOW                               | 7            |
| `hunter.events.spool.max_age`                | `24h`; nonnegative Go duration; explicit `0` means unlimited                   | 1            |
| `hunter.destination_access`                  | `enabled` or `blocked`; persisted destination state controls recovery          | 8            |
| `hunter.offline.*`                           | Ordered files, finite repeat, reader limits and explicit replay policy         | 11           |

Give new portable settings corresponding documented CLI/environment surfaces;
environment names use `LIPPYCAT_` plus the uppercase full path with underscores.
Document the deny-default behavior change and a concrete explicit-allow migration.

Verification:

- [ ] Exercise every setting through CLI, environment and YAML with effective-value assertions, including omitted versus explicit false/zero.
- [x] Cover malformed/missing explicit files, selected-file failure without fallback and root/effective-home discovery.
- [x] Cover complementary/conflicting aliases and a shared processor object.
- [x] Cover malformed lower-priority values replaced by a valid override, unrelated invalid leaves, overflow, negative capacities and unsupported explicit capabilities with no capture/store side effects.
- [x] Reject insecure reliable delivery, invalid trust roots, incomplete client certificate/key pairs and production verification bypass before capture or store side effects.
- [x] Use an in-process authenticated peer to observe API-key metadata on every RPC family and reconnect, and assert credentials never appear in errors or default logs.

## Phase 2 — Establish shared identity, clocks and ownership

Primary modules: [capture](../../internal/pkg/capture),
[pipeline](../../internal/pkg/pipeline),
[event analysis](../../internal/pkg/eventanalysis),
[detector](../../internal/pkg/detector), and
[hunter statistics](../../internal/pkg/hunter/stats).

- [x] Define one observation identity containing producer/capture epoch, source/interface or file argument/section/interface identity, IP version, ordered VLAN identity and supported tunnel scope. Keep unknown scope distinct.
- [x] Add a bounded immutable comparable local scope value for supplied producer/session/epoch, physical source/file identifiers, IP version, known/unknown domain and ordered VLAN/VXLAN/ESP facts; keep physical provenance separate from correlation policy and authority.
- [x] Preserve explicitly supplied scope through local packet/envelope adapters, hunter conversion and packet-only forwarding, synthesized SIP, tap ordinary/injected batching and local event projections. Preserve byte-range marks without changing stream/correlation keys or wire/storage schemas.
- [x] Mint physical activation scope in hunter/tap shared capture before observer publication: validate every source identity before opening handles, share one fresh capture epoch per invocation, and retain exact source name, original outer IP version and supplied live interface index across transformations. Keep unavailable delivery/domain/encapsulation/file facts explicit.
- [x] Preserve supplied live backend interface indices through capture, derived views, pipeline/wire adapters and hunter/tap conversion; keep file-domain interface IDs separate and unknown live indices uninferred. Reset each record's effective link type so a transformed predecessor cannot relabel it.
- [ ] Carry identity through fragments, TCP streams, detector flows, SIP scheduling/predecessors, DNS/RADIUS correlation, mail buffers, media association and event generation.
- [x] Use exact complete local observation namespaces for general event TCP reassembly and hunter SMTP, preserving original endpoints, known-zero facts and ordered encapsulation before native lookup or overlap preflight.
- [x] Scope event flow UIDs by the canonical observed-source namespace, including explicitly known per-packet domain fallbacks, while retaining explicit mirror equivalence, tuple-only Community ID, global identity-cache limits and existing EOF/clock lifetimes.
- [x] Carry explicitly supplied producer-session fallbacks through native envelopes and processor ordinary, duplicate-ledger and prepared event paths without replacing authoritative captured scope.
- [x] Preserve established event UIDs through active connection summaries and native TCP generations despite reuse-cache expiry/eviction, with bounded canonical mirror ownership, exact retirement and immutable completion identity.
- [x] Isolate detector classifications, cached results and SIP endpoint-pair promotion by explicitly supplied physical file interface index, preserving known-zero facts, display-label independence and aggregate limits.
- [x] Preserve independently checked VLAN/tunnel paths across direct, native-envelope and original-plus-recipe event ingress, including UID, TCP and association ownership, with truthful unavailable representations and pre-use contradiction checks.
- [x] Preserve validated physical source and checked path in native DNS packet tunneling evidence through UDP/TCP, hunter/tap callbacks and generic stamped-packet enrichment, retaining one global detector budget and independent selection-policy generations.
- [x] Isolate native SMTP/POP3/IMAP sessions, framing and failure barriers by separately checked physical VLAN/tunnel path, retaining one aggregate budget and session-owned namespace backing.
- [x] Isolate native hunter/tap and prepared-file RADIUS association by supplied physical source and independently checked path without relabeling public capture provenance or extending authority.
- [x] Require source-validated DNS correlation metadata for display RTT; preserve domain counts and average only correlated response samples.
- [ ] Preserve original and derived packet representations explicitly, including original lengths/time/link type and transformation provenance. Define the decoded view used for matching.
- [ ] Inject a coherent monotonic live clock and a per-pass capture-time high-water clock for replay. Keep credential validity, authorization, reconnect/pacing and shutdown on their own appropriate clocks.
- [x] Share an injectable high-water observation clock across detector results, flows, SIP pairs and state helpers; give offline classification and SIP continuation labeling independent per-pass capture-time ownership, inclusive expiry before refresh and no wall-clock cleanup workers.
- [ ] Introduce shared producer-wide reservations for retained payload and separately bounded metadata; specify transfer/release ownership between input lanes, merger output, collector, decoder and transport/spool.
- [ ] Define counter units, owner/reset lifetimes and observation boundaries now: original capture, selected product, intentional rejection, best-effort send, unique custody commit, event loss and final local packet loss.
- [ ] Provide immutable snapshot/test barriers and a metric epoch without mutating custody, consuming a spool or advancing authority.

Verification:

- [ ] Feed identical tuples through separate interfaces/VLANs/tunnels/files/epochs and prove no correlation, promotion, identity inheritance or reassembly leakage.
- [x] Test backward packet timestamps, wall-clock jumps, expiry exactly at its deadline and independent authorization expiry during paused replay.
- [ ] Exercise reservation transfers and all error/cancellation exits; check aggregate usage across multiple workers/domains rather than only each instance.

## Phase 3 — Publish coherent policy and preserve selection lifetimes

Primary files: [application filter](../../internal/pkg/hunter/application_filter.go),
[selection proofs](../../internal/pkg/hunter/selection_proof.go),
[policy manager](../../internal/pkg/hunter/filtering/manager.go),
[pattern matching](../../internal/pkg/filtering),
[forwarding](../../internal/pkg/hunter/forwarding/manager.go), and
[VoIP integration](../../internal/pkg/voip).

- [x] Project enabled, exactly targeted rules into one effective policy before building every matcher, capture restriction and active-filter count. Reject malformed/unsupported active rules and contradictory duplicate IDs.
- [x] Default hunter/tap application selection to deny and require explicit allow for unrestricted selection. Exclude capture-only BPF from application selection identities.
- [x] Derive advertised filter capabilities from the installed capture/application path; preserve an explicitly empty catalog and reject active unsupported families before publication.
- [x] Distinguish an absent authoritative policy from initialized empty policy. Make empty allow/deny explicit; selectors for a different protocol must not become an empty policy.
- [ ] Preserve local/remote BPF composition without attributing BPF as an application identity. Validate capture expressions before publication.
- [ ] Build and validate a complete candidate off-path, coordinate capture installation and retained work, then publish atomically. Unify initial/snapshot/incremental rollback and rejected/pending/applied outcomes.
- [x] Bind each selecting predicate to semantic definition and uninterrupted lifetime. Preserve equivalent renewals/description edits; invalidate changed, removed/re-added and allow-deny-allow evidence permanently for old bytes.
- [ ] Carry reconstructable selection evidence through memory/disk queues and applicable restart/replay. Revalidate at final transport admission, trim revoked IDs and require a surviving original match. Never convert ordinary local evidence into signed durable authority.
- [ ] Prevent newly enabled predicates from selecting previously retained bytes or earlier parts of a reconstructed message. Preserve capture-policy boundaries through asynchronous callbacks.
- [x] Return all matching IDs for overlapping CIDRs, duplicate exact addresses, normalized phones/fingerprints and mixed families. Keep direct and inherited attribution distinct and deduplicated.
- [x] Consolidate ASCII normalization and validation: SIP contains/prefix/suffix and escaped literal stars; whole-field domain/HTTP/email glob semantics; terminal-dot/host authority handling; phone schemes, international prefixes and punctuation; JA3/JA3S versus JA4 case rules.
- [x] Reject invalid patterns/escapes instead of reinterpretation, and preserve explicitly defined compound RADIUS AND semantics within ordinary selector OR composition.
- [ ] Integrate applicable policy/lifetime checks with local tap publication, SIP/media/SMS buffers and processor-granted media; preserve independent direct selection under ambiguous inherited ownership.

Verification:

- [ ] Revoke/change/remove/re-add predicates while work waits in each memory/disk/SIP/event/reliable stage; cover equivalent renewal, partial revocation and allow-deny-allow.
- [ ] Fail the second rule, BPF compilation or capture installation and verify no mixed old/new policy or partially rolled-back matcher remains.
- [ ] Compare complete attribution sets across scalar/batch and advertised accelerated paths, including overlapping addresses/phones/fingerprints and malformed fields.
- [ ] Test complete messages spanning publication boundaries and recovery of ordinary versus authenticated authority evidence.

## Phase 4 — Make capture activation and packet provenance complete

Link-width compatibility decision, before implementation: use a 32-bit local
`layers.LinkType` to preserve the existing protobuf field without aliasing unknown
values. File link codes remain limited to 16 bits: classic PCAP readers extract
the low word independently of its additional-information flags, and classic
PCAP/PCAPNG writers reject unrepresentable codes before writing headers. This
follows libpcap's [link-word definitions](https://github.com/the-tcpdump-group/libpcap/blob/master/pcap/pcap.h)
and the active [PCAP format draft](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/).
Unknown codes remain unknown; widening does not itself add a decoder.

Compact completed datasets are temporary and already reject incompatible schema
minors. Change their minor and record schema from 7 to 8 together, requiring
rebuilding older caches rather than migrating or interpreting changed rows as
old data. Version the temporary raw/locator sort keys when consuming their
reserved padding for full-width codes. Durable raw spool protobuf bytes and
normalized event payloads retain their existing formats.

At the full-width foundation boundary, registration, raw streams and packet
subscriptions did not negotiate general link width. Older consumers narrow
values above 255. That foundation restricted raw egress to the legacy range with explicit
errors and existing drop accounting for ordinary packets; reliable send failure
must retain pending durable data. Do not repurpose learned-evidence or event
versions as a link capability. The following cooked-v2 increment adds typed peer
negotiation and decoder/interface/transform integration. No new runtime dependency
or performance gate is needed.

Local capture and offline readers may retain unregistered codes as opaque frames;
numeric preservation does not itself establish decoding or matching support.
Virtual-interface conversion rejects unsupported wide framing before
allocation or byte inspection, rather than guessing that it is already raw IP.

Cooked-v2/width negotiation decision before the additive wire change: a dedicated
`raw_link_type_bits` offer/selection accepts only omitted/zero (legacy eight
bits), explicit 8, or 32. Width describes numeric preservation independently of
decoder support. Offers belong to hunter/processor registration, reliable/relay
open envelopes and packet subscription requests; selections belong to matching
registration/readiness responses. Keep this field out of `PacketBatch`, signed
identities/receipts and durable payloads. Omit the response field entirely for an
omitted legacy offer, since older strict control readers reject unknown fields.
Malformed values, selections wider than an offer, and capability changes after
readiness fail before payload admission. Freeze the intersection with the exact
registration/transport generation; central reliable proxies additionally limit
it to actual upstream readiness before replying downstream. The unprobed legacy
upstream direct-stream fallback stays at eight bits. Never rewrite queued or
retained data, infer support from unrelated versions, or retire custody to fit a
narrower successor route.

SLL2 capture-host interface indices are per-record physical facts. They remain
separate from section-local PCAPNG interface IDs even for file inputs, and must
not overwrite those file IDs or be resolved against the current host. Cooked
fragment reconstruction preserves the completing frame's prefix and decoder;
broader original/derived retention and encapsulation traversal remain open.

The existing vendored `pcap.TestBPFInstruction` fixture failed with libpcap
1.11.0 because it compared exact compiler instruction order. An isolated archive
of unchanged commit `ae13886d5171a21e8d7310a47d35311a1c79ef6e` reproduced
instruction 1 expected `{21 0 5 34525}` versus received `{21 0 2 2048}`.
The corrected test keeps the handwritten instruction fixtures, executes the
compiler output against packet expectations, and adds positive/negative TCP flag
and IPv4/IPv6 UDP cases plus truncated-header rejection. With only this test fix
applied to the isolated committed fork, the complete `pcap` race suite passes
under libpcap 1.11.0. There is no compiler, runtime or dependency change in this
fix. No width task is checked off by that independent test result.

Primary files: [hunter capture manager](../../internal/pkg/hunter/capture/manager.go),
[capture engine](../../internal/pkg/capture/capture.go),
[live source](../../internal/pkg/capture/pcaptypes/live.go),
[link types](../../third_party/gopacket/layers/enums.go), and
[pipeline envelopes](../../internal/pkg/pipeline).

- [x] Extend the coordinated readiness/rollback path to ordinary live capture: every requested source must open, install restrictions and activate before reporting capture ready.
- [x] Return interface, privilege, backend and BPF failures to the CLI; close previously activated sources and keep local failures out of processor retry classification.
- [x] Thread snaplen through all live backends; report requested and effective values and fail an explicit unsupported request rather than silently truncating to a smaller backend limit.
- [x] Preserve captured/original lengths and nanosecond timestamps in affected packet output writers; reject inconsistent metadata or explicit output-header overflow without truncation.
- [x] Widen link-type handling end to end and add Linux cooked-v2 decoding/interface identity. Audit capture, envelopes, readers, adapters, protobuf conversion, PCAP writing and consumers for narrowing casts.
- [x] Preserve full-width numeric link identity through the shared enum, unknown decoders, wire adapters, readers and temporary indexes; reject unrepresentable output values before writing file headers.
- [x] Refuse unnegotiated wide-link raw egress at actual peer boundaries, count local best-effort discards without stopping subsequent sends, and preserve reliable pending custody across refusal/recovery.
- [x] Add a typed wide-link receive capability before enabling wide raw delivery to processors, relays and packet subscribers. Until negotiated, reject values above 255 visibly and preserve reliable custody.
- [x] Add cooked-v2 decoding, capture-host interface identity and correct fragment/ESP framing, then verify all consumers before advertising support.
- [x] Replace fixed-order VXLAN/ESP-NULL packet replacement with bounded traversal. Preserve nonfragment original bytes/link type separately from verified analysis views and scoped transformation recipes; full fragment-contributor original preservation remains open in the cross-cutting contract.
- [x] Define unsupported nesting/depth and malformed tunnel outcomes explicitly; opaque/unsupported content cannot gain a positive semantic match, while validated outer IP facts remain eligible for independent IP selection.
- [ ] Integrate the same source readiness, identity and provenance behavior in tap and applicable shared consumers.

Verification:

- [x] Start multiple interfaces with one failing open or filter install; assert rollback and one local startup error with no partially active advertised hunter.
- [x] Exercise snaplen range, unsupported configuration and activated-value mismatch through injected sources; round-trip records larger than 65,535 bytes with distinct captured/original lengths and submicrosecond timestamps through shared and processor writers.
- [x] Exercise snaplen boundaries, captured/original length and timestamp preservation, Ethernet/cooked/cooked-v2/raw formats and interface identity.
- [x] Test supported nested VXLAN/ESP-NULL arrangements, depth exhaustion and malformed frames; verify nonfragment raw output remains original while matching uses the declared derived view.

## Phase 5 — Enforce resource envelopes and safe reconstruction

IPv6 pool compatibility decisions: share one admission/expiry owner across
isolated correlation maps in a capture activation or ordered input pass. Retain
the existing 8,192-fragment per-datagram cap and 30-second idle default; use
aggregate operational defaults of 4,096 retained datagram slots, 16,384 fragment
copies and 16 MiB payload, drawing on existing bounded capture/file envelopes.
These are resource defaults, not latency/throughput qualifications. Typed
`IPv6DefragConfig` overrides are functional through capture options and ordered
reader context; portable CLI/environment/YAML controls remain under the open
fragment-configuration task, without advertising an ineffective flag.

Ignore exact duplicate ranges without refreshing idle retention. Reject every
other overlap, including byte-identical partial overlap, and release payloads
immediately. Retain a bounded conflict barrier in its already reserved datagram
slot until the existing deadline; do not refresh it on further rejected input.
Atomic offset-zero/M-zero fragments bypass queued datagrams, barriers and
retention pressure. Use zero-offset per-fragment headers and next-header choice,
retain validated extension prefixes and include their copies in the byte budget.
These choices follow the applicable overlap/first-header rules in
[RFC 8200 section 4.5](https://www.rfc-editor.org/rfc/rfc8200.html#section-4.5)
and independent atomic processing in
[RFC 6946](https://www.rfc-editor.org/rfc/rfc6946.html).

Use a shared nondecreasing high-water clock and inclusive expiry before use;
expire offline state from capture time rather than the live maintenance clock.
Closing a scope releases its reservations and fences late mutations without
closing siblings. Expose local/pool snapshots separately and report the shared
pool once. Keep wire/storage formats and capture-domain grouping unchanged;
broader producer reservations and ESP transformation/cache work remain open.

IPv4 compatibility decisions: keep existing configured limits and reject incoming
fragments at capacity without evicting retained datagrams. Exact duplicate
intervals with equal bytes and terminal status consume no additional retention
and do not refresh idle age. Accept partial overlaps only when all shared bytes
agree; conflicting bytes, malformed keyed fragments and contradictory terminal
bounds invalidate that datagram. Preserve an owned zero-offset header, including
options, and enforce the full length against it. Small final fragments remain
valid; non-final payloads must be positive multiples of eight. Header/alignment
rules follow [RFC 791, section 3.2](https://www.rfc-editor.org/rfc/rfc791#section-3.2);
conflict rejection is this application's conservative interpretation policy.

Expire state at its idle deadline before lookup/admission, independently of sweep
cadence. A per-defragmenter high-water clock prevents backward input time from
restoring expired state. The ordered reader advances it for every valid input
record, including records excluded by BPF; the shared capture loop advances it
for visible offline records. Live callers keep their live clock. Retain the
legacy capacity-eviction field with no new evictions. Do not add an eviction
option, change capture-domain grouping, claim aggregate producer reservations
are complete or change wire/storage formats in this increment.

SIP scheduling compatibility decisions: change the default promotion pool from
65,536 candidate flows with concatenated prefixes to 4,096 scheduling promotions
with complete packet-local SIP starts. Keep the existing 120-second idle default.
Partial TCP prefix and cleartext TCP/UDP port hints are separate opt-ins; default
ports contain only 5060, while an explicit empty list disables port matching.
Expose positive promotion capacity/idle settings and both hint switches with
strict CLI/environment/YAML selection in hunt and tap. Keep typed port lists
owned after configuration. These settings never grant semantic or output
authority and do not control application TCP reassembly.

Use a global least-active heap with immutable insertion order breaking equal-time
ties. Expire inclusively before lookup with nondecreasing capture time; ordinary
non-TCP records also advance expiry. Only payload on an existing promotion
refreshes activity; protected ACK/control packets retain priority without
refreshing. Opening SYN resets tuple state, SYN-ACK preserves it, and FIN/RST is
classified before removal without creating lasting terminal state. Separate
supplied node/session/epoch, domain, file and encapsulation identities while
preserving mirrored physical interfaces in their supplied domain. Use the same
projection for TCP predecessor ordering. Keep telemetry observational and use
file capture time rather than wall time. No wire/durable format changes or
performance gates accompany this default change.

TCP admission compatibility decisions: reject a new general analysis connection
at the existing resolved `MaxReassemblyStreams` quota without flushing admitted
streams. Register only actual factory-created connections and retain an owner
pointer for each generation; repeated/stale completion cannot release its
replacement. Preserve the existing default inherited from the resolved connection
limit (100,000 when omitted). Add an explicit native stream-factory nil refusal
contract which creates no connection, slab or discard entry and releases pending
creation waiters. A later packet may retry admission after capacity returns.

Use that refusal contract for SIP factory closure and configured stream-quota
pressure too. Preserve its existing shared bidirectional/sharded CAS reservation,
worker/rearm release and `voip.max_streams` / `--tcp-max-streams` zero-for-unlimited
behavior. Repeated refused attempts may increment stream-drop diagnostics more
than once for a tuple. General `ReassemblyRejected` likewise counts admission
attempts, not unique connections or raw packet loss; retain `ReassemblyEvicted`
for compatibility without quota-triggered increments. Include general refusals
in tap's existing analysis-loss status. No wire/storage shapes, default limits,
SIP parsing authority or performance gates change. Aggregate application payload,
contributor/metadata and queued-page accounting remain separate open work.

TCP integrity compatibility decisions: production capture assemblers enable
strict comparison against native queued and `KeepFrom` pages before accepting,
mutating or delivering incoming payload. The raw native utility retains its
permissive default for compatibility with existing direct users. Byte-identical
retransmissions remain benign. A differing overlap rejects the entire incoming
payload, clears retained pages in both directions and keeps a failed generation
in its existing connection slot until teardown, expiry or a distinct opening SYN.
Failed traffic cannot refresh its idle age. An optional synchronous observer
clears semantic state before native pages are released; it must not block or
reenter the assembler. No additional tuple map or unbounded payload history is
introduced.

Application ownership compatibility decisions: extend strict native preflight
with an optional synchronous `StreamRetainedOverlapChecker`; forward it through
the capture wrapper. Check native pages first and consult the application owner
only when native bytes do not conflict. Counter bytes describe the detecting
owner's differences, not a union or sum of duplicate copies. Existing `Stream`
and `ScatterGather` interfaces remain compatible. An optional sequence-range
visitor exposes actual native container positions, including saved/queued data,
SYN normalization and wrap; external implementations without positions return
unsupported without inventing a sequence from capture metadata.

General event framing keeps separate directional state within one admitted
connection. Preserve the existing connection framing and TLS handshake limits
across both directions rather than multiplying them. Track live sequence extents
over existing application bytes without copying payload or retaining released
history. Coalesce consecutive extents, trim consumed prefixes and transfer TLS
record payload positions before consuming record headers. Release extents with
completion, semantic abort and SSH takeover; keep SSH's existing shared connection
roles and reservation ownership. Retain pending close-delimited HTTP headers in
the same framing buffer until EOF, using an explicit body offset rather than
consuming their authority early. Copy only the five TLS record-header bytes while
that record still contributes pending handshake payload; release them after its
last contribution is consumed, including coalesced successor handshakes. Count
those headers inside the existing shared TLS byte envelope. Empty TLS records
contribute neither retained input nor pending handshake metadata authority.

SSH retains exact positions for incomplete lines/packets and its bounded split
signature probe. Preserve ordinary `Feed` callers, add positioned feeding and a
borrowing visitor, and compare only actual filled bytes rather than allocated
packet capacity or duplicate header copies. A parsed banner remains live pending
metadata until the half's terminal event; borrow its existing string and retain
only fixed sequence/terminator facts. Stop, terminal output, EOF and conflict
release comparison ownership while preserving existing reservation accounting.

SIP owns original copied chunks through queues, reader state, bufio lookahead,
normalized framing, embedded-CR replay and rearm. Exact raw-byte checkpoints,
rather than normalized string lengths or reader-return boundaries, release
consumed input. Compare/fence and message admission/release use the same short
ownership lock; parsing, handlers and blocking I/O remain outside it. Keep
one-time notification cleanup distinct from preflight fencing. Publish worker
completion before draining its old queue under the existing rearm lock, so racing
sends cannot strand ownership. An admitted blocked handler may finish and keep
actual bounded lookahead allocations alive until worker exit; clearing comparison
metadata does not authorize early slot/budget release. Offline SIP tracks the same
live copied-buffer positions through consumption and validated gap recovery.

General SMTP retains raw MAIL/RCPT and all pending DATA evidence, including body
bytes omitted from previews, inside the existing shared 1 MiB framing envelope.
Oversized pending transactions now abort; checked body-size representation bounds
apply before mutation. MAIL replacement, RSET, QUIT and successful local DATA
completion release metadata and evidence. Fresh diagnostic parsing prevents stale
DATA authority from leaking into later commands.

The opt-in connection-aware capture reader registry tracks the existing SG copies
through queue, pump and parser ownership with exact raw logical offsets and
per-direction sequence positions. Local reader closure leaves its peer healthy;
conflict, known gap and queue overflow fence both halves. A shared short lock
serializes fault publication with semantic admission, without holding it through
handlers. Unconverted legacy readers retain their existing behavior.

CLI HTTP adopts separate directional readers and atomic message handoff. Headers
and captured body previews remain owned; discarded body tails and validated chunk
framing release ranges promptly. `HTTPStreamFactoryConfig.MaxHeaderBytes` adds a
resident metadata bound of 1 MiB by default across start lines, headers and
trailers, with individual chunk-size lines bounded separately. This is an
operational resource limit, not a performance acceptance gate. The worker cap
counts each direction and serializes reservation with shutdown. Normal shutdown
interrupts and joins copy/parser/pump workers; replay drains native EOF first.
Email reader adapters now use tracked directional ownership and bounded pending
transactions as described below. Hunter SMTP raw retention is scoped and bounded
as described below; complete shared mail accounting and mode integration remain open.
This coverage does not complete aggregate payload/contributor/metadata accounting.

Comparison of the remaining bytes copied into application parsers or worker
queues is still required; released or previously emitted bytes are not verified.
Known conflicts fence
general analysis, SIP workers, generic reader adapters and offline SIP. General
analysis stops after known unrecoverable gaps; preserve SSH's affected-direction
gap handling and the existing bounded SIP gap recovery. A SIP handler admitted
before the atomic fence may finish; later handoffs and old-generation rearming
are refused.

`NewTCPHalfStream` now returns a lifecycle-owning `*TCPStreamReader` rather than
`*io.PipeReader`; existing inferred and `io.ReadCloser` consumers remain compatible,
but explicitly typed callers must update. Closing the reader also joins its pump.
Queue overflow and known gaps abort with an integrity error instead of joining
bytes across loss. HTTP consumes complete supported header/body framing even
when previews are disabled; incomplete framing delays or suppresses its event.
Integrity errors cannot complete close-delimited bodies as ordinary EOF does.
This does not add request-method correlation or broaden supported HTTP framing.

Local conflict counters count events and differing retained bytes. General
`ReassemblyAborts` counts failed semantic generations; SIP exposes
`ConflictingOverlapAborts`, and offline SIP exposes `IntegrityFaults`. Tap includes
general aborts in its existing analysis-loss aggregate without changing raw packet
loss. Remote telemetry, aggregate TCP byte/metadata envelopes and parser-held
comparison remain open. No wire/storage format, configured limit, new dependency
or performance acceptance target changes.

Primary modules: [packet buffering](../../internal/pkg/capture/capture.go),
[SIP classifier](../../internal/pkg/capture/sip_flow_classifier.go),
[IPv4 reconstruction](../../internal/pkg/capture/defrag.go),
[IPv6 reconstruction](../../internal/pkg/capture/ipv6defrag.go),
[detector](../../internal/pkg/detector),
[TCP engine](../../internal/pkg/reassembly), and
[protocol buffers](../../internal/pkg/email/tcp_buffer.go).

Detector compatibility decision: the existing three 100,000-entry defaults
remain unchanged. Bounded command and checked-constructor startup reject explicit
zero, negative, null, malformed, fractional and overflowing values before
activation. Canonical prefixed environment values precede YAML. Limits are frozen
at construction, and a shared detector with different existing limits is rejected.
Explicit low-level unbounded primitives remain outside bounded factories; legacy
implicit no-error wrappers fail visibly on invalid configuration. Owned offline
classification uses all three established fixed defaults rather than global SIP
configuration; record changed analysis labels without changing disk schema or the
canonical event analysis revision. Existing wall-clock expiry remains a separate
offline-clock task.

Add optional `DetectorTelemetry.sip_ip_pair_pressure_episodes` at field 17. Older
readers ignore it; older sources omit it, which means unavailable rather than
measured zero. Preserve explicit zero, detached snapshots, existing field units
and nil detector availability through source, processor, JSON and TUI. A detector
snapshot must never create the detector. No new warning/flow-control policy or
performance gate follows from publishing this field.

Fragment configuration compatibility decision: preserve existing IPv4 and IPv6
limits, scope ownership, native duplicate/conflict rules and reject-without-eviction
admission. Common YAML/environment ingress accepts positive decimal counts and
positive Go duration strings; omitted keys retain defaults, while explicit zero,
null, negative, malformed and overflowing values fail. Typed zero-filled embedding
configurations retain their existing default semantics. Canonical environment
values precede YAML. Freeze resolved limits for each capture activation or ordered
input pass, and do not consult an overridden family's global section. Publish no
new flags, eviction modes, reason-counter wire shapes or performance gates in this
configuration increment. The broader structured rejection-reason row remains open.

- [x] Add shared retained-input byte admission and the regular-lane share while preserving separate packet capacities, SIP-first service, fallback counters and TCP predecessor ordering.
- [ ] Bound merger/output/collector payload explicitly and release reservations exactly once through success, fallback, overflow, transfer, cancellation and forced shutdown. Count shared allocations once.
- [x] Include independently allocated encoded `Metadata.Payload` arrays in the existing shared forwarding payload allowance, with overlap deduplication, disk-credit transfer and exact release through route replacement, sender/cancellation failures and shutdown.
- [x] Bound hunter queue-owned packet arrays through input overlap, merger/output, synchronous collector, incomplete/reconnect-persistent batches, ordinary sender and overflow handoff; count overlapping storage once and release through refusal, policy trimming, transfer, cancellation and final retirement. Keep native tap parity and independently retained parser/metadata scopes open in the parent requirement.
- [x] Extend shared queue payload ownership to native tap capture, detection workers, current/published batches and synchronous processor handoff; preserve native metadata/evidence behavior and separate release from processing acknowledgements, with finite backpressure and explicit impossible-coexistence errors.
- [x] Borrow immutable packet storage in synchronous native metadata carriers, eliminating their full-packet copies while preserving checked physical fields/recipes, evidence/metadata validation and independent owned transport exports.
- [x] Make SIP promotion capacity, idle time, port hints and packet-local partial-prefix hints configurable. Use complete-prefix default, deterministic least-active eviction with insertion tie-break and scoped bidirectional keys.
- [x] Handle initial SYN versus SYN-ACK, FIN/RST and expiry-before-refresh correctly. Keep hinting independent of application reassembly and refresh only on qualifying traffic.
- [x] Harden IPv4: compare duplicate/overlapping bytes, invalidate conflicts, preserve the zero-offset header, validate non-final alignment and terminal bounds, expire before use and default to rejecting incoming work at quota.
- [x] Add IPv6 aggregate datagram/fragment/payload and per-datagram limits with early conflict invalidation and correct atomic-fragment handling. Share budgets across scoped owners rather than multiply them.
- [x] Expose fragment scopes, units/defaults, expiry/rejection/eviction reasons and optional explicit eviction policy through validated configuration.
- [x] Resolve strict IPv4/IPv6 YAML and canonical environment limits before command side effects or checked capture/ordered-reader activation; freeze per-activation/pass values, honor explicit typed overrides and document existing scope, units and reject-without-eviction behavior.
- [x] Publish bounded primary fragment rejection reasons with saturating totals in native shared-capture snapshots/session heartbeats and both local TUI families; preserve attempt/datagram/gauge units, raw-loss separation and existing admission order. Ordered-reader publication is qualified in the final offline fragment diagnostics update below.
- [x] Reject explicit unlimited detector settings in bounded operation and retain separate flow/cache/SIP-pair pressure, expiry and eviction diagnostics.
- [x] Refuse new general TCP connections at quota without flushing admitted streams; preserve existing bidirectional SIP quota behavior across shards without retaining refused native connections.
- [ ] Consolidate TCP payload/metadata accounting, including application buffers, contributors and queued-page retention across the relevant shared owners.
- [ ] Detect conflicting TCP overlaps before interpreting retained bytes; identical retransmissions remain nonduplicating. Stop affected semantic interpretation after an unrecoverable gap/conflict.
- [x] Compare native queued/`KeepFrom` bytes before mutation or delivery; reject whole conflicting segments and fence affected semantic generations without refreshing failed traffic.
- [ ] Extend conflict comparison to bytes retained by application parsers and worker queues, with explicit bounded ownership and release.
- [x] Add sequence-aware application preflight and general runtime ownership for incomplete per-direction framing buffers and copied TLS payloads, trimming consumed bytes without retaining history.
- [x] Preserve pending HTTP/TLS header authority, SSH parser/probe and pending-banner bytes, and live/offline SIP framing through exact consumption and semantic handoff checkpoints.
- [x] Track opt-in bidirectional capture reader ownership through queue, pump, parser consumption and atomic handler handoff; adopt it for CLI HTTP with bounded headers, serialized directional worker admission and joined shutdown.
- [x] Retain general SMTP transaction command/header/body evidence and conservative capture provenance inside the shared framing envelope; release metadata and evidence on transaction reset/completion and reject unrepresentable body counts before mutation.
- [x] Adopt tracked directional ownership, serialized worker admission, joined shutdown and bounded pending SMTP/IMAP/POP3 framing in standalone and multiprotocol email factories; preserve raw transaction/literal authority and capture-order POP3 correlation.
- [ ] Complete ownership comparison for pending derived metadata, SMTP previews, SSH parser internals, reader pipelines and SIP worker/parser buffers; include their metadata reservations in the shared envelope.
- [x] Bound scoped mail sessions, total retained bytes and per-session content/contributors; implement stale-session cleanup and explicit loss instead of silent oldest-packet discard.
- [x] Cancel and join each legacy SMTP, IMAP and POP3 session tracker cleanup worker at Stop; reject post-stop session creation, release retained session maps and keep repeated/concurrent Stop idempotent across file-pass instances.
- [x] Replace global hunter SMTP packet buffers with per-capture, scoped native-generation owners; bound session/packet/raw-byte/content retention, count detached leases, expire before refresh and report loss without silent oldest-packet removal.
- [x] Share standalone SMTP/IMAP/POP3 reader session and byte ownership across both directions and multiprotocol capture; reserve parser/literal/preview backing before allocation, retain charges through callbacks, expose refusal diagnostics and validate settings before capture/output setup.
- [x] Retire idle event TCP parser generations before record reuse at inclusive scoped deadlines; preserve physical timestamps, backward-time fences, existing non-TCP batch summaries and recovery-policy compatibility.

Verification:

- [ ] Exercise every configured limit at its boundary, over capacity and after release across multiple interfaces/workers; assert correct scope and no budget multiplication.
- [x] Preserve existing SIP priority/demotion/predecessor tests and add deterministic promotion eviction, deadline expiry and scope-collision cases.
- [x] Test duplicate versus conflicting IPv4/IPv6 fragments, alignment, atomic fragments, out-of-order completion and pressure without evicting existing work by default.
- [x] Test new-connection rejection without collateral flush, shared bidirectional/sharded SIP quota, orphan controls, tuple replacement, ownership release and retry after capacity returns.
- [ ] Test TCP identical/conflicting overlap and metadata exhaustion independently of payload exhaustion.
- [x] Test native retained overlap geometry, identical retransmission, SYN payload and sequence wrap, both-direction cleanup, failed-generation aging/replacement, semantic fences, reader closure, queue overflow and incomplete HTTP framing.
- [x] Test parser/worker-held conflicting bytes and metadata exhaustion independently of payload exhaustion.
- [x] Test general buffer/TLS conflicts after native release, whole-suffix rejection, identical retransmission, sequence wrap, consumed-prefix release, fragmented-input extent coalescing, opposite-direction isolation and shared framing-limit enforcement.
- [x] Test pending HTTP/TLS headers, SSH framing/banners, SIP queue/read-ahead/message/replay/rearm ownership, publication/cancellation races, and offline copied buffers through conflict, commit, discard, gaps and fresh generations.
- [ ] Check ownership/loss accounting after parser error, cancellation, EOF, timeout and shutdown; use race checks for affected concurrent owners.

## Phase 6 — Unify shutdown and reconnect ownership

Primary files: [CLI runtime](../../cmd/hunt/runtime.go),
[hunter lifecycle](../../internal/pkg/hunter/hunter.go),
[connection cleanup](../../internal/pkg/hunter/connection/manager.go), and
[forwarding lifecycle](../../internal/pkg/hunter/forwarding/manager.go).

- [ ] Replace protocol sleeps and conditional joins with one shutdown coordinator using the first stop request's monotonic origin, drain budget and total budget.
- [x] Replace the hunter CLI's ordinary sleep/conditional join with an unconditional start-hook result join; accept successful early completion and preserve a run error that arrives during cancellation before protocol/store cleanup.
- [x] Guard each hunter instance's single run and persistent-store release: reject active close/repeated start, serialize concurrent closes, delay tracked worker launch until its join is installed, and prove capture-owner quiescence before releasing run ownership or stores.
- [ ] Fence new capture immediately; finalize bounded analyses, seal/drain work, retain unsettled durable records, then cancel and join every sender/receiver before store close.
- [ ] Include nested heartbeat/control readers and late callbacks in ownership/join tracking. Repeated stops share the original deadline and cannot restart drain.
- [ ] Return clean, incomplete-delivery, cleanup-failure and deadline-exceeded outcomes with unsettled responsibilities; preserve the original capture/auth/authority/durability error as the terminal cause.
- [ ] Define safe deadline handling for uncooperative owners: fence mutation and retain exclusive store ownership until workers cannot access it. Do not turn a timed-out join into permission for concurrent store close.
- [ ] Keep packet-derived DNS/RADIUS/SIP/mail and decoder state owned by capture lifetime; reconnect replaces stream ownership without resetting correlation or metrics. Actual capture epoch changes reset the appropriate analysis state.
- [x] Preserve existing packet-mode DNS tunneling evidence across transport replacement and reset it on real capture-source boundaries; keep queued old DNS metadata parse-only after a gap.
- [x] Preserve sticky failover, endpoint cooldown, stale-disconnect rejection and cancellation-before-generation-replacement behavior.

Verification:

- [ ] Stop while capture, parsing, stream send/receive, spool commit or heartbeat is blocked; verify the defined result and no mutation after resource release.
- [ ] Cover repeated signals, early completion, drain expiry and total expiry with injected clocks and barriers rather than long sleeps.
- [ ] Reconnect between a RADIUS/DNS request and response and within a segmented message; preserve correlation for the same capture lifetime and invalidate it for a new epoch.

## Phase 7 — Correct sender readiness, controls and pacing

Primary files: [connection setup](../../internal/pkg/hunter/connection/manager.go),
[packet sender](../../internal/pkg/hunter/forwarding/manager.go),
[reliable raw stream](../../internal/pkg/hunter/packetforwarding/client.go),
[event sender](../../internal/pkg/hunter/eventforwarding/client.go), and
[event spool](../../internal/pkg/hunter/eventspool/spool.go).

- [x] Add a data-admission barrier released only after stream attachment, initial flow control and required initial policy are coherent. Queue/spool backlog must not race initial PAUSE or policy application.
- [x] Accept valid readiness, flow-only, receipt-only and combined raw controls according to field presence. Validate the whole envelope before readiness, pacing, ACK or custody mutation.
- [x] Reject wrong version/identity, invalid field combinations, nonpermitted ordinary ACK fields, unknown enums and control errors without retiring records.
- [x] Honor initial event PAUSE before offering backlog; reject malformed/unknown controls and validate ACK/NACK against persisted offered history rather than only the current stream's counters.
- [x] Apply initial event SLOW as a persistent paced state as well as later SLOW transitions.
- [x] Persist enough offer/history information to reject future ACKs after restart while permitting legitimate previous-stream cumulative ACKs. Do not discard payload on an unproven ACK.
- [x] Replace ticker-phase and one-shot SLOW delays with a persistent monotonic admission deadline based on the last actual data send admission; apply it to every affected product.
- [x] Handle PAUSE→SLOW→RESUME/CONTINUE consistently without blocking ACK/control processing. Cancel waits promptly and avoid stale ticker bursts after idle periods.
- [x] Permit event loss-only progress while data is paused, including behind retained payload, without advancing or consuming ordinary payload incorrectly.
- [x] Keep reliable raw loss reporting live during an already-blocked data-admission wait; retain payload identity and signed snapshot authority without consuming pacing admissions or forwarding counts.
- [x] Validate assigned hunter identity: accept the configured identity or reject incompatible assignment without relabeling queued/retained data.
- [x] Keep best-effort forwarded counts at successful whole-message send and reliable counts at unique durably committed custody; retries/duplicate receipts add no new unique delivery.

Verification:

- [ ] Use preloaded memory/disk/spool backlog with initial PAUSE, delayed policy, rejected ingress and failed stream attachment; prove no premature send or dequeue loss.
- [x] Test valid field-presence variants and malformed combined controls atomically, including a valid receipt attached to invalid flow/error/ACK fields.
- [x] Exercise out-of-history ACK, prior-stream ACK, duplicate receipt, wrong identity and restart with pending losses without unauthorized retirement.
- [x] Check SLOW spacing after idle/control changes with an injected clock and verify loss-only progress during PAUSE.

## Phase 8 — Bind retained work to destinations and persist access state

Primary modules: [raw packet configuration](../../internal/pkg/hunter/packetforwarding),
[raw retention](../../internal/pkg/hunter/reliable_packets.go),
[event spool](../../internal/pkg/hunter/eventspool),
[private storage](../../internal/pkg/securestore), and
[connection selection](../../internal/pkg/hunter/connection).

- [ ] Add authenticated logical destination binding to event session policy, manifests, replay, ACK authority and policy fingerprints. Preserve source/session/epoch/sequences and original destination on every retained record/loss.
- [x] Treat endpoint changes as routing only within the configured authenticated destination; unrelated endpoints cannot inherit backlog or acknowledge it.
- [x] Version the event storage change and implement explicit recovery for legacy destination-less directories. Require verifiable migration input or quarantine with an actionable error; do not guess historical authority from the current address list.
- [ ] Add persisted enabled/blocked destination state and reason. Classify authenticated revocation or destination permission failure separately from network failure and invalid/untrusted peer input.
- [x] Stop new reliable production for a blocked destination across endpoint failover and restart; preserve existing custody, historical identity and valid receipt processing.
- [x] Require explicit authenticated same-destination re-enable; omission, startup defaults and endpoint edits cannot erase a persisted block.
- [x] Implement administrative purge with exact committed loss coverage before deletion. Preserve uncertain state on failed commit/cleanup and prevent stale control generations from unblocking a destination.
- [x] Document directory ownership and rollback/upgrade behavior for raw/event stores, including unsupported downgrade and independent destination namespaces.

Verification:

- [x] Recover retained events/raw records across same-destination endpoint failover, unrelated destination change, blocked restart and explicit re-enable.
- [x] Upgrade a legacy event directory, reject ambiguous migration, and inject failure before/after manifest publication without relabeling or deleting evidence.
- [x] Verify block persistence, receipt handling while blocked, forged/untrusted control rejection and purge failure/uncertainty with exact loss retention.

Re-enable is qualified for hunter packets/events and the shared processor/tap
event router. Each owner captures only explicit startup intent and its exact
saved block generation. Raw authentication requires fresh end-authority proof
for the complete retained identity; events require the verified bound stream's
accepted Open and full policy CAS. Address edits, default values, old readiness,
reconnects and stale callbacks do not create another target. Actual direct and
relayed raw tests and real event-Open restart/reblock tests provide the evidence.
Offline purge and blocked-delivery/failover qualification are recorded in their
follow-ups below.

Directory ownership and upgrade behavior are documented in
[Store ownership and upgrades](../PROCESSOR_FAILOVER.md#store-ownership-and-upgrades)
and the matching English, German and Catalan manual section. The guidance covers
independent destination directories, complete stopped-owner backups, preserved
identity/pins/keys and encryption usage ledgers, unbound backlog quarantine,
sticky access formats and unsupported downgrade. `make manual-check` and
`make manual` pass for every configured edition; current translated messages
are complete in both catalogs.

Legacy upgrade verification is covered by the current event-spool recovery
suite: drained legacy state binds through a versioned checkpoint; retained
unbound records or losses are refused byte-for-byte before repair. Rename failure
preserves the old owner, directory-sync uncertainty requires reopen, and the
published destination remains immutable after recovery. Record-only migration
also rejects ambiguous journals and malformed identity. The complete raw and
event spool race suites pass three repetitions (1.940s and 6.504s respectively).
See `destination_test.go`, `destination_access_test.go`, `failure_test.go` and
`durability_test.go` in `internal/pkg/hunter/eventspool`.

## Phase 9 — Validate signed wire bytes and coordinate peer compatibility

Primary modules: [policy signatures](../../internal/pkg/filterpolicy),
[receipt validation](../../internal/pkg/packetreceipt),
[protobuf schemas](../../api/proto),
[generated transport code](../../api/gen), and
[processor ingress](../../internal/pkg/processor).

- [x] Define versioned canonical byte/signature vectors for policy, media grants and raw receipts, including the exact signed input/domain separation, ordering and unknown-field behavior.
- [x] Validate bounded raw signed bytes before lossy typed decoding: duplicate singular/map/oneof fields, nonminimal encodings, nested lengths, recursion, field counts and unknown content.
- [x] Enforce the policy envelope before allocation: 4 MiB, 10,000 filters, depth 32 and 100,000 traversed fields, with checked identifier/collection bounds. Retain stronger valid key/certificate checks.
- [ ] Implement matching producer/verifier changes on hunter and processor, regenerate affected schemas with the project's tooling and explicitly negotiate/reject incompatible revisions.
- [ ] Version receipt/media signature-input changes; never silently substitute a prefix or reinterpret a queued signed artifact under a different format.
- [ ] Preserve pinned signer, authority/domain/owner/revision, destination, content digest, sequence and durable commit checks for all supported versions.
- [ ] Keep verified reliable TLS/mTLS and the recorded TLS version policy intact across old/new wire negotiation; an encoding mismatch cannot trigger a security downgrade.
- [ ] Define retained-data upgrade/replay and key rotation behavior, including records signed under a supported earlier format and unsupported downgrade.

Verification:

- [x] Check golden bytes/signatures across both peers, supported algorithm/key profiles, malformed ambiguous encodings and exact size/depth/field boundaries.
- [ ] Exercise old/new peer combinations with explicit acceptance or rejection, restart with earlier retained artifacts, key rotation and corruption/commit uncertainty.
- [ ] Confirm no malformed wire control retires custody or weakens ordinary-versus-signed authority separation.

## Phase 10 — Complete stream-aware protocol selection and integration

Primary modules: [hunter protocol setup](../../cmd/hunt),
[event runtime](../../internal/pkg/eventanalysis),
[application matching](../../internal/pkg/hunter/application_filter.go),
[HTTP](../../internal/pkg/http), [mail](../../internal/pkg/email),
[TLS](../../internal/pkg/tls), [DNS](../../internal/pkg/dns), and
[VoIP](../../internal/pkg/voip).

### Common message pipeline

- [ ] Observe/reconstruct bounded eligible traffic before field-based positive selection. Avoid rejecting split DNS/TLS/HTTP/mail fields before their bytes reach reassembly.
- [ ] Preserve contributing original packets, direction, observation scope, truncation/conflict status and policy lifetime; select completed messages and inherited responses using explicit evidence.
- [ ] Unify protocol-port configuration, framing/resource limits and packet/event semantics. Unsupported/encrypted fields remain unavailable and cannot satisfy positive predicates.
- [x] Install bounded native DNS packet reconstruction before domain selection; preserve exact split/coalesced originals with immutable contributor predicates, conjunctive message owners, common-only attribution and final producer revalidation.
- [x] Consolidate the legacy DNS tracker with scoped bounded correlation including transport ports, high-water/live clock semantics and framed TCP handling.
- [x] Preserve capture-lifetime RADIUS typed matching, compound criteria, malformed-input rejection, request/response ambiguity and correlation through transport reconnect.

### HTTP and HTTPS

- [x] Replace packet-local hunter HTTP interpretation with shared bounded stream framing, including configured nondefault ports, request/response association and HEAD response semantics.
- [x] Share strict header and chunk framing between packet metadata, native HTTP readers and serial event analysis; reject TE/CL ambiguity, conflicting duplicate lengths, malformed delimiters and prohibited trailers without stream resynchronization.
- [x] Use capture-ordered HTTP control for native readers and serial event analysis: bind responses at their first captured byte, preserve informational requests, apply HEAD framing, fence CONNECT/101 in both directions and retain authorizing request headers through dependent handoff.
- [x] Resolve hunter HTTP ports, selectors and body settings with typed flag/environment/YAML precedence; apply configured ports to capture and packet selection, clone filter arrays and bound explicitly enabled packet-local body keyword previews.
- [x] Reject explicit unsupported hunter HTTPS keylog file/pipe modes before debug, file, transport or capture setup; remove misleading decryption advertising.
- [x] Reject ambiguous Transfer-Encoding/Content-Length, duplicate conflicting lengths and invalid framing; stop the affected direction rather than resynchronize unsafely.
- [x] Wire remote host/URL matcher branches and canonical host/path/query views; unavailable/unrecognized content must not bypass a configured positive selector.
- [x] Wire body/header/content limits and keyword selection to the actual retained content with explicit capture enablement.
- [x] Complete matched-session TLS-key delivery, authorization and decryption before advertising HTTPS content filtering; otherwise reject that explicit mode. Reliable key side products need their own acknowledged identity/retention path.

### TLS and ECH

- [x] Extract the existing bounded TLS record/handshake framer for shared event and native-packet use, retaining record-header and payload dependencies across coalesced owners.
- [x] Require one exact complete hello for packet-local TLS field authority; trailing, fragmented, truncated or incomplete payload cannot borrow an earlier hello's selectors.
- [x] Select dedicated hunter TLS events only after bounded native hello completion, applying configured ports and current selectors at the completed-message boundary.
- [x] Install shared native TLS reconstruction before packet selection, with exact original contributors, conjunctive coalesced owners, captured predicate lifetimes and final producer revalidation.
- [x] Require complete unambiguous ClientHello/ServerHello extension framing before fingerprints; reject duplicate/invalid extensions and compute valid no-extension fingerprints.
- [x] Keep legacy and negotiated versions separate, correct JA3S, handle HelloRetryRequest explicitly and validate GREASE/list/order behavior for JA3/JA3S/JA4.
- [x] Preserve ECH offer counts and ClientHello availability; opaque inner names remain unavailable across packet and event selection.

### SMTP, IMAP and POP3

- [x] Wire plaintext SMTP and POP3 hunter packet modes to bounded native analyzers and completed-message remote field selection; reject unavailable modes and output profiles before startup.
- [x] Complete IMAP and combined `all` hunter packet modes with bounded native analysis and remote field extraction; reject unsupported framing and output profiles explicitly.
- [x] Reject unsupported hunter mail output profiles, implicit TLS ports and inactive mail options before startup side effects; default to plaintext SMTP on ports 25/587 and resolve CLI/environment/YAML settings strictly.
- [x] Implement bidirectional SMTP transaction state: successful DATA response, dot unstuffing, folded headers, MAIL/RSET envelope reset, transaction correlation and STARTTLS opacity.
- [x] Share bounded, capture-ordered SMTP control state across directional reader factories and scoped hunter generations; require captured DATA approval, decode dot transparency/folded headers and stop plaintext interpretation after successful STARTTLS.
- [x] Apply the shared control rules to general event SMTP reconstruction with nonblocking approval queries, retained authorizing replies, conservative reply provenance, role validation and a shared raw-framing/control budget; qualify raw processor, local-source and hunter event transport paths.
- [x] Select completed hunter SMTP envelopes and unfolded subjects using bounded capture-time predicate lifetimes; retain packet-local IP provenance, local-filter conjunction and admission/seal revalidation without reviving withdrawn rules.
- [x] Preflight and reserve live SMTP provider proof metadata before construction, transfer reservations through producer custody, and release them after the final check or terminal discard, including normal EOF and close.
- [x] Implement and independently verify the bounded retained-original/owner graph core and grouped provider contract; keep native multi-transaction activation and end-to-end qualification open.
- [x] Preserve independently surviving SMTP selection across coordinated ordinary policy changes without weakening genuine capture-authority generation fences; qualify actual filter-manager publication rather than direct matcher updates alone.
- [x] Preserve the concrete typed SMTP selector catalog through startup capability finalization; exclude unrelated RADIUS ingress and reject unsupported installed or pending policies before capture.
- [x] Detach completed SMTP transaction originals with ordered client/authorizing-reply frontiers; preserve later queued transactions across delayed completion/reset callbacks and refuse indivisible raw packets crossing a completion boundary.
- [x] Classify native SMTP transaction/control/unavailable/encrypted ranges before reader handoff, reserve ledger and immutable snapshot metadata against scoped limits, and publish separate controls only with their own captured packet evidence and local guard. Drain eligible trailing originals at normal EOF without borrowing completed-message fields.
- [x] Introduce process-local grouped SMTP selection evaluation with one policy snapshot, separate packet IP evidence and whole-original flat attribution; retain the one-owner production wiring while native shared ownership remains unavailable.
- [x] Activate the bounded retained-original graph for native SMTP best-effort and reliable packet paths; qualify shared owner conjunction, truthful metadata/IDs, early independent packet selection and coordinated predicate revocation.
- [x] Preserve native SMTP ownership for identical full/partial retransmissions while raw proof remains retained, fence conflicts through external publication leases, and refuse historical semantic inheritance after raw release.
- [x] Preserve SMTP envelope fields, retained input and cumulative pending-byte limits across rejected DATA retries; qualify address/subject selection, added recipients and truthful native packet metadata.
- [x] Make SMTP parser resource/read failures explicit before reader cleanup, fence both directions and prevent native FIN timing from converting a failed session into clean EOF publication.
- [x] End SMTP interpretation at directional QUIT cutoffs while retaining earlier reply associations and bounded raw packet selection; deny message authority to coalesced and later post-QUIT bytes.
- [x] Preserve independent raw packet selection across accepted SMTP STARTTLS, classify encrypted tails at exact directional cutoffs, and retain reader/graph custody until actual EOF or cancellation.
- [x] Qualify native reset/replacement reply timing through actual parser abandonment, preserving later originals and truthful selection; verify detached grouped-proof refusal and exact scoped loss/release under configured envelopes.
- [x] Reserve SMTP raw spans, packet slots and snapshot allocation across concurrent admissions and terminal callbacks; calculate exact hunter snapshot budgets without allocating and expose safe graph ownership gauges through existing buffer diagnostics.
- [x] Reserve SMTP packet/selection array capacity across old/new queue replacement and legacy lease splits; retain full graph-tail backing and detached lease charges through external release. Size scope-key text without allocating decoded layers.
- [x] Reserve legacy SMTP common proof intersections before allocation, including old/new overlap and first-contributor copying; transfer final charge to lease selection custody and expose bounded first-abort session counters without diagnostic content labels.
- [x] Reserve SMTP session descriptor and retained identity footprint before allocation; keep its session/aggregate charge through final owner retirement, replace uncharged map backing with an intrusive registry and expose fixed session bytes separately from content.
- [x] Bound retained SMTP abort callback text through final callback/session retirement and preserve exact-capacity raw/ancillary copies without weakening first-cause diagnostics.
- [x] Publish safe native SMTP buffer snapshots through existing debug logging on cleanup ticks and shutdown; preserve live detached ownership and fixed abort counters without content labels or logging under capture/store locks.
- [x] Carry SMTP original raw/source-identity charges through admission, cloning, queueing, discard, graph and legacy leases; reserve descriptors and retained text before provider callbacks without consuming the parser/proof content limit.
- [x] Extend carried SMTP metadata charges to provenance descriptors/path and exact ancillary arrays, including recognized capture-stamp backing; detach source containers before retention and preserve quota/lifetime ownership.
- [x] Reserve and independently clone attached RADIUS observation backing before SMTP admission callbacks; carry all descriptor, array and text charges through cancellation and detached legacy/graph leases until release.
- [x] Qualify native shared-original attribution at real LI manager task lookup using explicit synthetic mappings, preserving common-only task claims and leaving unsupported SMTP delivery and signed authority qualification explicit.
- [x] Serialize packet batch detachment through final selection release and custody admission so concurrent timer/parser flushes preserve original order; keep release outside the batching mutex and prove ordering at blocked-release barriers for sink and queue outputs.
- [x] Support indivisible raw packets contributing to multiple SMTP transactions without leaking later bytes, losing contributor evidence or reviving selection after a policy change.
- [x] Enforce the SMTP preview byte bound after UTF-8 sanitization, preserve original bytes and body accounting, and remove legacy packet diagnostic address values.
- [x] Preserve empty SMTP body lines within the encoded preview bound, reset each transaction and qualify actual body-keyword selection against the retained preview.
- [x] Detach local email filter pattern arrays at construction so caller configuration edits cannot change installed selection without explicit replacement.
- [x] Honor body-capture opt-in and content limits; remove default sender/recipient/subject diagnostic disclosure or require an explicit sensitive-output setting.
- [x] Integrate bounded scoped mail sessions and stale cleanup from phase 5 into both command and event paths.

Continue shared-original work using the detailed
[SMTP ownership plan](smtp-shared-original-ownership.md). Its native range
classification and retained-owner graph are active; remaining production failure,
exhaustion and LI qualification stays open in that plan.

### SIP, media, SMS, SSH and DNS notices

- [ ] Preserve existing negotiation and multipart machinery while applying common scope, conflict, lifetime and final-output checks.
- [ ] Extend focused SIP tests into complete packet/event paths for forks, provisional/late offers, PRACK, UPDATE/re-INVITE, endpoint retirement/reuse and ambiguous ownership with surviving direct selection.
- [ ] Verify complete-message SMS decoding/assembly, duplicate/conflicting multipart parts, contributor limits, expiry and selection revocation between parts without trusting supplied completion status.
- [ ] Verify SSH direction/role/cleartext/HASSH handling and DNS notice scope, bounded evidence, detector generation and negotiated kinds through actual hunter/processor paths.
- [ ] Keep unsupported-kind, analysis and transport loss visible without folding event counts into packet totals.

Verification:

- [ ] For each affected protocol, run complete, every relevant segmented boundary, retransmitted, coalesced, truncated, malformed, ambiguous and resource-exhausted inputs through both command packet and event paths.
- [ ] Assert selected original bytes and complete attribution, not just parser fields; include publication boundaries and response inheritance.
- [ ] Compare real hunter/processor output with equivalent local tap behavior and retain existing ECH/SMS/RADIUS/SSH/DNS-notice integration coverage.
- [x] Assert explicit rejection of unsupported HTTPS/mail modes and no content/credential leakage in default diagnostics.

## Phase 11 — Add bounded offline hunter capture

Primary modules: [hunter source manager](../../internal/pkg/hunter/capture/manager.go),
[shared capture readers](../../internal/pkg/capture),
[hunter configuration](../../cmd/hunt/config.go), and
[protocol runtime](../../internal/pkg/eventanalysis).

- [x] Add ordered `hunter.offline.files` / repeated `--read-file`; selecting files suppresses omitted live `any`, while explicitly combining live sources and files fails.
- [x] Reuse bounded PCAP/PCAPNG/GZIP readers, source order by default, no deduplication and one finite pass by default. Reject zero/unlimited repeats and explicitly unsupported timestamp sorting.
- [x] Provide a shared finite argument-order runner with duplicate paths, backward timestamps, all-input header/filter preflight, one open input at a time, unbuffered cancellable handoff and joined consumer completion; retain existing reader constraints pending hunter/tap lifecycle integration.
- [x] Give the hunter capture manager an internal finite file-source owner with preflight readiness, stable per-generation completion/result snapshots, input-only queue closure after source join and explicit refusal of implicit file rewind; keep command/config exposure pending full downstream drain integration.
- [x] Give local capture an internal finite file-source path with ordered ingress, cancellable batch backpressure, replay provenance, exact local capture timestamps and source-to-processor normal/error completion after accepted batch drain; retain command exposure and remaining protocol/time-domain qualification as open work.
- [x] Integrate internal reliable-packet hunter file ownership with initial policy readiness, source and protocol joins, final producer sealing, verified custody and confirmed-loss completion; preserve accepted-prefix delivery on reader failure and refuse active policy replacement before mutation, with command and remaining output-profile qualification still open.
- [x] Expose reader budgets and reconcile these proposed configurable defaults with shared-reader constraints: packet 1 MiB, decoded record 16 MiB, producer reader buffering 64 MiB, task-owned temporary storage 1 GiB, 1,024 file arguments and 4,096 aggregate active interface descriptors. Enforce checked `max_packet_bytes + 16 <= max_record_bytes <= max_reader_bytes`; these are operational limits, not performance gates.
- [x] Validate lengths, alignment, interfaces, endianness, timestamp resolution/offset/overflow, compressed trailers and concatenated members before accepting affected records.
- [x] Select bounded PCAP/PCAPNG parsers after exactly one outer gzip layer for direct and registry-backed inputs; qualify concatenated stream members, checksum/size/trailer failures, trailing garbage, nested-compression rejection and indexed cleanup without a partial base.
- [x] Validate classic PCAP fractional timestamp ranges, checked PCAPNG tick/offset conversion and nonzero interface snaplen before accepting records; preserve valid wide seconds/nanoseconds timestamps and prior streaming records on later input failure. File snaplen must not trigger whole-file allocation.
- [ ] Preserve file argument/section/interface/record identity and original timestamps. Mark timestamp-less records synthetic using the current high-water time or zero before the first timed record.
- [x] Prepare a closed internal offline-provenance codec with exact timestamp availability and explicit original/representative-derived semantics; retain legacy encoding and refuse sidecars at unsupported network, queue and durable recovery boundaries before processing, acknowledgment or retirement.
- [x] Add explicit sticky internal sender-spool and receiver-custody format preparation before any offline sidecar publication; preserve legacy stores, custody identity and signatures, enforce closed preallocation validation, and qualify uncertain writes, restart and downgrade refusal without advertising external support.
- [x] Preserve exact file facts through internal scoped-call carriers and explicit source decoding; distinguish file scopes from live/legacy analysis and retain supplied replay high-water without promoting transport identity or capture authority.
- [x] Prepare checked exact-time projections for PCAP, owned call analysis and remote presentation; preserve represented bytes/link/lengths, refuse unsupported file retention and classic-PCAP times, and verify failed output cannot settle duplicate admission.
- [x] Synthesize effective timestamps for explicitly timestamp-less source-order PCAPNG records from the shared pass high-water, while retaining physical missing timestamps and explicit provenance; cover both byte orders, backward timed records, argument boundaries and fresh-pass reset.
- [x] Wire actual hunter/tap application detectors and edge DNS analyzers to capture-owned live/replay clocks; carry ordered BPF-excluded progress and final EOF high-water, including event-only capture and synthetic-zero/pre-year-1 cases, without advancing authorization time.
- [ ] Apply high-water expiry before each valid record; backward timestamps cannot revive state. New passes revalidate inputs, get new capture epochs and reset fragments/TCP/detector/promotions/media/SMS/mail analysis without renewing authorization.
- [x] Expire event-runtime connections, inventory and protocol associations before validated record reuse, including within batches; separate capture/watcher clocks, refuse expired DNS tunneling evidence and preserve backward observations without merging retired state.
- [x] Provide an explicit internal next-pass source boundary requiring successful reader completion, joined consumer and drained queues; preserve historical completion tokens and pinned capture policy, retire the old epoch only at that boundary and revalidate inputs before a fresh activation. Reset owned replay detector/cache/flow/SIP promotion clocks while retaining policy, accelerator resources and cumulative telemetry.
- [x] Provide internal settled-custody packet epoch rotation, fresh producer sessions, delivery-attempt frontier reset and joined payload-only stream replacement on the existing authenticated registration; retain original authority deadlines and cumulative delivery counters. Keep repeat-count exposure pending full run/native/event lifecycle integration.
- [x] Integrate a positive finite pass count into one hunter run and non-LI local tap: settle each source/native/delivery tail before rearming, recreate pass-owned native analysis and replay state, preserve run-owned policy/remote authority/event session/counters, stop on source or transition failure and publish final completion only after the final pass. Expose strict total-pass CLI/configuration counts.
- [x] Extend finite local tap passes to LI with immutable physical pass identity, private SIP/RTP media and delivery ownership, lookup-only logical correlation on later passes, joined accepted output tails and unchanged authorization, revocation and expiry checks.
- [x] Implement unpaced backpressure without capture-loss accounting and optional cancellable timestamp pacing; connection waits do not advance the replay clock.
- [x] Provide per-call cancellable packet-buffer admission across lane serialization and capacity waits; keep accepted-tail draining separate from input closure, preserve TCP/SIP lane order and expose paused/closed admission without manufacturing overflow loss.
- [x] Detect changed input identity during a pass, distinguish EOF from corruption/cancellation and finalize incomplete analyses without invented future timestamps.
- [x] Keep a dedicated local injection consumer alive through explicit TCP EOF finalization, join parser/orchestrator producers before closing their owned injection channel, release final completion callbacks and join the tap runtime on normal completion or cancellation.
- [x] Guard direct offline cursor reads with opened-file and named-path identity, size and modification-time checks before and after reads; preserve input-change errors at EOF and compare finite-runner execution against preflight metadata.
- [ ] Release all reader reservations and task-owned temporary files on failure/cancel/EOF. Deliver prior accepted records with an explicit final source failure if later input is corrupt.
- [x] Retain a reachable, retryable cleanup owner when reader close fails, preserve its original terminal source error and charged reservations, and retry only after joined reader work in hunter and local tap shutdown. Keep locator registry cleanup behind retained scan-lease retirement.
- [ ] Support packet/event and applicable reliable output without relabeling replay as new capture attempts; integrate equivalent local file-source behavior in tap.
- [x] Preserve supplied file provenance through hunter/forwarding normalization, immediate VoIP selection and derived SIP products; classify reliable file-source connections as historical even for newly produced sequences and verify processor learning remains disabled.

Verification:

- [x] Exercise ordered repeated paths, multiple PCAPNG sections/interfaces, both timestamp precisions/byte orders, synthetic timestamps and backward time.
- [ ] Cover truncated/corrupt/oversized records, GZIP concatenation/checksum/trailing garbage, changing input, unsupported sorting, every reader limit and failed cleanup.
- [ ] Pause/reconnect mid-pass, cancel during backpressure/pacing and replay multiple passes; assert identity, expiry, state reset, finalization and reservation recovery.

Finite completion must keep transport alive through source join, packet-input
closure, protocol finalization, final batch publication and the applicable
delivery/custody barrier. Use a distinct processing-completion signal; the hunter
wait group also owns connection/statistics workers and cannot provide that
barrier. Tap must propagate normal source completion through `LocalSource`,
`Processor.Start` and its command runtime, keeping TCP/injection consumers alive
until their final contributions drain. Cancellation cleanup alone does not prove
EOF completion. Preserve `SourcePCAPReplay` and original capture-time authority;
do not round-trip file timestamps through `UnixNano` or substitute wall time for
epoch zero.

Processor address changes must not reopen file readers or install live recursion
exclusions. Current capture-policy restart paths rewind files, including initial
filter application and historical event-policy replay; replace them with
cursor-preserving policy boundaries before exposing that behavior. Revocation and
expiry must still stop old authority. A hot matcher replacement is sufficient
only where the existing equivalent-capture selection path already qualifies it;
it cannot silently change the cursor's compiled BPF or event semantics.

## Phase 12 — Complete telemetry and health publication

Primary modules: [hunter statistics](../../internal/pkg/hunter/stats),
[connection status](../../internal/pkg/hunter/connection/manager.go),
[system metrics](../../internal/pkg/sysmetrics),
[batch statistics](../../internal/pkg/hunter/forwarding/manager.go), and
[wire fields](../../api/proto).

Telemetry delivery includes its consumers. Existing hunter heartbeats carry
cumulative snapshots to the processor's hunter manager, which exposes them in
status/topology responses for management clients and the remote TUI. Packet-batch
statistics are a second compatible reporting surface, not additional increments
to sum into heartbeat counters. Local tap status needs equivalent meanings.
For each added or corrected field, qualify production, transport, processor
storage, API projection and the intended diagnostic/display consumer together;
an unused wire field alone does not complete publication.

| Information | Intended use and consumer |
| --- | --- |
| Capture, selection, handoff, custody and stage-specific loss | Processor status and management diagnostics explain where traffic stopped; packet and event units remain distinct. |
| Queue occupancy, capacity, owned bytes and retained age | Local diagnostics and remote status identify pressure and backlog using actual owners; unavailable values stay explicit. |
| CPU, RSS, visible capacity/limits and sample time | Processor status and remote TUI show resource usage and existing resource warnings without treating repeated snapshots as fresh samples. |
| Reliable attempts, replay, duplicate receipts and loss coverage | Delivery diagnostics distinguish retries from new traffic and committed custody from attempts. |
| Health, terminal faults, availability, epoch and saturation | Processor status and remote clients distinguish readiness, stale/unknown readings and failure without a heartbeat clearing the cause. |

These are operator-observability requirements. Existing processor flow control
continues to use its established queue-pressure rules; publishing a new metric
does not by itself define a new automatic throttling or recovery policy.

Source-statistics availability compatibility: add an optional
`ConnectedHunter.source_stats_reported` boolean without replacing the existing
`stats` object. Processor-owned policy/admission diagnostics must remain
available before a source reports statistics. Explicit false means no
stats-bearing heartbeat has been recorded since registration; true means a
snapshot was received, including a snapshot containing zeros. Registration and
re-registration reset this state; a heartbeat without stats preserves it and the
last snapshot. Absence from an older processor means unknown source-report
availability, not false or a measured zero. Preserve this distinction through
JSON, topology, remote conversion and TUI presentation. This additive status
field does not change event/raw custody formats, identity, selection authority,
heartbeat generation fencing, freshness guarantees or health policy. Older
readers ignore the new field and retain their existing numeric display.

Batch queue refusal compatibility: optional
`BatchStats.batch_queue_refused_packet_products` (field 16) and
`HunterStats.batch_queue_refused_packet_products` (field 47) add cumulative
packet-product envelope counts for final batch queue admission refusals. Hunter
memory overflow followed by failed/unavailable disk retention counts once;
successful spill does not. Tap local publication counts only its actual full
queue. Processing, policy, send, reliable-retention and retirement failures do
not enter this new counter. Existing `batch_channel_drops` retains its mixed
legacy aggregate and already includes these queue refusals; neither it nor
`packets_dropped` receives an extra addition. Older readers ignore the optional
field; absent older-source measurements remain unavailable, while explicit zero
means measured zero. New counters saturate at uint64 maximum (a lower bound),
reset with the source statistics owner and are alternative cumulative snapshots
across batch and heartbeat reports. This does not introduce a unique-original
loss estimate, an event-loss unit or a new flow-control input.

Heartbeat registration compatibility: `HunterRegistration.heartbeat_generation_version`
(field 8) offers version 1. `RegistrationResponse` selects version (field 12) and
an opaque 32-byte generation (field 13); `HunterHeartbeat.heartbeat_generation`
(field 5) echoes the selected identity on every report. This is ephemeral status
ownership, independent of RPC authentication, source selection and custody.
Tokens are never projected into status/topology/JSON or persisted in spools.

| Hunter / processor | Selection and guarantee |
| --- | --- |
| New / new | Version 1 plus an exact 32-byte generation; established and delayed first reports from old registrations fail without mutation. |
| New / legacy | Version 0 with no token; the hunter explicitly warns about legacy status ownership. No delayed-first generation guarantee. |
| Legacy / new | Version 0 with no token. Admitted streams are pinned to their original registration, but delayed first reports cannot prove generation. |
| Legacy / legacy | Existing behavior; no new fencing guarantee. |

Unsupported versions and malformed response tuples fail closed. A current
version-1 registration rejects absent, malformed or different tokens; this is not
an implicit fallback. Each registration admits one heartbeat stream, and a stream
cannot switch hunter ID or token. Registration replacement rotates its identity;
late cleanup cannot release a replacement's stream. The receive/update/publication
boundary checks request cancellation and current ownership together. Accepted
notification publication and topology flushes preserve registration order.
Processor stale/cleanup age uses its local monotonic receipt clock for accepted
heartbeats and existing packet-activity refreshes; sender timestamps no longer
control that age. Last-heartbeat status timestamps are processor receipt wall
time, initialized at registration before the first activity. Receipt freshness
does not imply fresh counters, source activation or valid capture authority.

Finite-source final publication uses the existing heartbeat and response wire
messages. After the file reader joins, readiness is WARNING while accepted
protocol output and reliable custody drain; queued originals retain their capture
epoch and existing authority proofs. After those owners settle, clean completion
reports STOPPING and source/terminal failures retain ERROR precedence. Completion
requests a report through the sole registration-owned heartbeat sender and waits
for that report's own response, not an earlier periodic acknowledgment. Responses
must echo the sent timestamp on the same stream; this existing response contract
also applies to legacy generation-zero peers, without strengthening their
registration ownership guarantee. No packet/event/spool format changes.

The existing effective hunter `SendTimeout` additionally bounds the final status
operation, starting after producer/custody settlement and covering admission,
send and acknowledgment. Its existing five-second default is unchanged; this is
not a total capture, custody-drain or shutdown budget. Caller cancellation remains
independent. A failed final status operation returns an error, joined with the
original source error where present, instead of declaring successful finite
completion. Source identity and completed custody are not reset by reporting.

Retained raw-custody observation compatibility: RawPacketStatus adds
`oldest_age_state` (field 14), optional `spool_state_reported` (15),
`last_sequence` (16), `pending_loss_ranges` (17), `durability_uncertain` (18),
`cleanup_fault` (19) and `closed` (20). Absent spool-state presence means legacy
unknown; explicit false means no spool owner was sampled, and true qualifies the
new gauges and fault booleans. Existing status consumers that drop this message
still yield unavailable data. Readers preserve optional presence and additive
fields through detached processor, topology, remote and JSON snapshots.

Age state is `known`, `empty`, `restored_unknown` or `unavailable`; absent or
unrecognized values are unknown. A known age may legitimately be zero. Empty
means no retained packet records, not zero pending loss ranges. Current-process
committed records retain process-local time.Time origins; recovery never invents
elapsed time from persisted wall timestamps. The existing `oldest_age_ns` is zero
unless age is known, so older readers require an upgrade to distinguish these
states. Persisted creation times, expiry rules, storage versions and capture or
authorization clocks are unchanged. Reading status does not expire work, write a
checkpoint, allocate authority or retire records.

Pending loss ranges count retained coverage ranges, not lost packets or source
records. Sequence frontiers are producer-local sequence positions, not unique
packet counts or rates. Uncertain, closed and cleanup-fault observations qualify
gauges as last known and cannot assert new custody. Cleanup error text remains
local; only fault presence is transmitted. The existing `replayed` compatibility
field still counts packet products from successful delivery-call returns,
including first delivery. It is neither a retransmission-attempt counter nor a
durable ACK-transition count: cancellation or post-commit cleanup failure may
prevent a successful call return after custody advances. It remains omitted from
the remote custody view. There is no event/raw payload format or retained-data
migration in this increment.

Raw delivery-counter compatibility: RawPacketStatus adds the optional `delivery`
message (field 21). Its fields are `epoch` (1), `batch_send_attempts` (2),
`packet_product_send_attempts` (3), `repeat_batch_send_attempts` (4),
`repeat_packet_product_send_attempts` (5), `acknowledged_batches` (6),
`acknowledged_packet_products` (7), `exact_duplicate_batch_receipts` (8),
`exact_duplicate_loss_receipts` (9), `loss_send_attempts` (10),
`acknowledged_loss_receipts` (11), `saturated` (12),
`unclassified_batch_send_attempts` (13) and
`unclassified_packet_product_send_attempts` (14). Absence means unavailable from
older producers or embedders; an empty epoch is not a qualified measurement. A
present nonempty epoch qualifies measured zeros. Older readers ignore this
message and retain their legacy fields; no stored-data, packet/event payload,
receipt signature or authorization migration is involved.

One random process-local measurement epoch belongs to one opened spool observer.
The observer survives connection replacement, but reconstruction creates a fresh
epoch even when durable producer/session identity is restored. Its counters are
not reconstructed from the ledger and cannot be summed across epochs as durable
lifetime totals. Actual batch transport calls count attempts and packet products,
including calls returning errors, after validation/admission; readiness and
loss-only traffic do not increment packet counters. Equal-to-highest previously
observed sequence counts a repeat, higher sequence is a first observation, and
lower sequence has unclassified repetition status in the bounded tracker. The
first attempt observed after restart is not proof of original first delivery.
Classification never changes send admission or custody.

Acknowledged batch/product counters advance only with a verified matching receipt
and newly committed local durable ACK transition. They are observed within the
counter lock around that existing transition, including when cleanup subsequently
returns an error or the sender waiter is canceled. No-op, uncertain and
uncommitted transitions do not increment them. Exact duplicate counters cover
only the existing most-recent authenticated per-stream receipt caches, separately
for batch and loss receipts; unmatched/older receipts remain rejected under the
existing transport contract. Loss send attempts and newly acknowledged loss
coverage remain separate from packet products. Counter addition saturates at
uint64 maximum and a sticky overflow marker qualifies the result as lower bounds.
Snapshots copy counters and spool state under a consistent lock order without
advancing custody, expiring work or writing storage. Broader event-profile,
legacy-counter, shutdown and tap qualifications remain separate open tasks.

Fragment status compatibility: `HunterStats.fragments` (field 52) carries a
versioned optional `FragmentTelemetry`. Version 1 has actual `capture_epoch`,
mode `live` or `offline_final`, IPv4/IPv6 messages and fixed primary rejection
reasons. Absence from an older source is unavailable; both families and their
reason messages must be present to qualify a measured zero. Unknown version,
mode, empty epoch or unrepresentable gauges remain unqualified for display but
are preserved in detached public status messages. Offline-final gauges must be
retired zeros. Rejection saturation qualifies only rejected-attempt totals and
reasons, not legacy observed/completed/expired counters or exact gauges.

The capture epoch is independent of the source collector epoch, connection and
heartbeat registration. Each current stats-bearing heartbeat replaces the
previous fragment snapshot; nil fragment data clears availability. A heartbeat
without stats preserves the previous report. Registration replacement resets
reported values and retains existing exact-registration fencing. Tap virtual
hunter status uses the same detached message. Processor status/topology, CLI
JSON and remote conversion preserve availability; Statistics and Nodes display
per-hunter snapshots without adding polls, families, topology copies or epochs.
Live mode is last-sampled owner state, including a final pre-retirement sample,
not a freshness or readiness guarantee. Offline mode publishes the one final
physical pass summary after retirement, including zero-product passes. Capture
modes preserving raw fragments need not perform reconstruction.

This increment uses management heartbeats, including the existing acknowledged
finite-source final report. Packet-batch metrics are not a second fragment
publication path: historical/replayed batches lack ordering semantics for
replacing current management snapshots. Older processors ignore the additive
field; newer processors receiving older hunters retain unavailable data. No
packet/event payload, retained storage, signature, authorization or flow-control
contract changes. Live fragment sampling does not depend on kernel statistics
availability and does not synthesize kernel readings or advance expiry clocks.

- [x] Increment original captured records at initial hunter ownership before queue admission; synthetic reconstruction, event production and retries are not new captures.
- [x] Publish qualified per-capture IPv4/IPv6 fragment snapshots through actual hunter heartbeat and native tap status, processor storage/status/topology, CLI JSON and remote Statistics/Nodes; preserve availability, epochs, primary reasons and rejection-only saturation without adding packet loss.
- [ ] Separate selected products, intentional policy rejection, successful best-effort handoff, unique committed custody, exact final packet loss and event losses by stage/reason.
- [ ] Preserve cumulative capture/process counters through route and buffer replacement; reconstruct durable gauges independently after restart. Saturate counters with sticky markers rather than wrap.
- [ ] Replace the generic-drop alias to batch-channel loss with actual stage counters and account shutdown/retirement/revocation separately. Successful SIP demotion remains nonloss.
- [ ] Publish actual slot occupancy/capacity and unique owned bytes from reservation owners. Distinguish absent queues and unavailable/zero-capacity samples in local diagnostics and compatible legacy fields.
- [x] Synchronize overflow-buffer sequence/stat snapshots with concurrent reads and writes so pending counts remain coherent without a data race.
- [ ] Publish metric epoch, units, scope, availability and saturation where existing wire fields are insufficient. Use the controlled snapshot barrier to compare heartbeat/batch definitions.
- [x] Preserve coherent CPU/RSS/capacity/timestamp sampling and unavailable first CPU sample. Resolve current memory cgroup membership/ancestor limits and changes; distinguish failed RSS/limit reads from measured zero.
- [x] Validate Linux process CPU counters and kernel clock rate; invalidate failed/regressed samples, preserve measured zero and reset baselines across collector generations. Keep one active worker and join it on stop.
- [x] Refresh Linux memory membership and applicable visible v1/v2 ancestor limits each sample; propagate explicit RSS availability and finite/unlimited/unavailable limit state through hunter, tap, processor and TUI status without cached stale values.
- [ ] Keep reliable progress, attempts/replays, duplicate receipts, retained age/bytes, loss coverage and fault/uncertainty separate; telemetry must never mutate ownership. Handle wall-clock changes and unknown restored age explicitly.
- [x] Distinguish count-only event loss before identity allocation from exact range coverage afterward; retain terminal pending loss visibility even when no later ordinary event is produced.
- [x] Saturate dispatcher enqueue, fanout, drop and sink-error counters within their own epoch; preserve identity-stage refusal markers and carry observed overflow through hunter queue-loss sampling and tap native status.
- [x] Saturate direct analysis-runtime and runtime-owned SSH cumulative counters with a distinct diagnostic epoch and sticky parent overflow observation; preserve gauges, authority generations, resource refusal behavior and separately scoped tracker counters.
- [x] Report actual per-observation retention refusals independently of saturated ledger diagnostics; preserve DNS malformed/refusal classification, budget enforcement, exact gauges and releases, and parent overflow visibility.
- [x] Make duplicate-detector snapshots observational, saturate cumulative decisions within a separate diagnostic epoch, and expose compatible status metadata without changing claim decisions or resource bounds.
- [x] Saturate DHCP/NTP association diagnostic counters within per-owner epochs, preserve exact gauges and association decisions, and retain overflow in runtime/source parents across tracker and runtime replacement without mutating policy or status-read behavior.
- [x] Preserve the hunter's first terminal setup, producer or storage cause through cancellation and owner cleanup; keep ordinary cancellation and committed retention-policy losses nonfatal, and give latched faults precedence over healthy transport and graceful stopping.
- [x] Propagate checked post-readiness capture faults before cleanup, join readers and cancellation watchers, preserve the first cause in hunter and tap, and fence stale capture generations while retaining benign offline EOF and deliberate cancellation.
- [x] Implement fault-aware health for connecting, negotiating, ready, retry/cooldown, stopping and terminal failure. A successful heartbeat cannot erase capture/auth/authority/durability failure.
- [x] Preserve the last setup or negotiation failure in selection status while all processor candidates cool down; retain it across timer waits and replace it when the next connection attempt starts.
- [x] Define pressure/loss warning units, numerator/denominator and sample lifetime; unknown/zero captured denominator yields unavailable percentage.
- [ ] Preserve safe default diagnostics and consistent field meaning across hunter, processor and tap consumers.

Verification:

- [ ] Observe counters at controlled queue/send/receipt barriers, including queue full before dequeue, failed whole-message send, duplicate replay/ACK, event-only output and shutdown discard.
- [ ] Replace routes/buffers, restart with retained work, saturate counters and compare heartbeat/batch snapshots without resets or double counting.
- [x] Test unavailable/initial samples, fractional CPU quota, nested/changing memory limits and wall-clock changes.
- [x] Keep a healthy heartbeat while injecting a fatal producer/storage/authority fault and verify health and terminal cause remain truthful.

## Phase 13 — Qualify integrations and publish operator documentation

- [x] Maintain a public coverage ledger linking each assessment finding to its implementation, focused tests and result. Mark unsupported/not-run distinctly from passed and record source/schema/storage revisions. See the [32-finding ledger](../research/hunter-completeness-coverage.md), reviewed at `1d007cb7`; individual regression pointers are not represented as newly executed tests.
- [ ] Qualify generic and protocol hunters in best-effort packets and supported event/reliable profiles, with processor-owned/shared policy, enabled/blocked destinations and single/sticky-failover routes as applicable.
- [ ] Exercise source activation, policy change, scope collision, resource exhaustion, malformed control, restart recovery, signed-wire compatibility and bounded shutdown in integrated scenarios. Use subprocess crash tests only where needed for actual durability boundaries.
- [ ] Verify local tap parity and targeted sniff/watch/processor regressions for changed shared APIs. Validate all relevant `all`, `hunter`, `processor`, `tap`, `cli`, `tui` and LI combinations; run CUDA-specific checks only where the dependency/toolchain is available.
- [ ] Run focused Go tests with the applicable build tags and race checks for ownership changes. Run `make test` for the required all-tag suite and LI package suite, `make build-matrix` for affected build partitions, and `make verify-no-li` for LI exclusion. Ask before tests requiring execution outside the sandbox or live capture privileges; do not report those checks as passed when unavailable.
- [ ] Update command references, effective configuration, defaults, failure/health meanings, destination unblock/purge procedures, storage/wire migration and explicit unsupported-mode errors alongside each implemented behavior.
- [ ] Update affected English manual content and every configured translation in `docs/manual/languages.json`; review changed fuzzy entries and preserve examples/links/heading IDs. Run `make manual-check` and `make manual` for every edition.
- [ ] Format files before staging and commit each verified implementation increment together with checked plan tasks and evidence. Record any remaining blocked checks and their concrete cause without marking their tasks complete.

Each deliverable is ready when its behavior and failure transitions are observed
through the real command/transport boundary, its migration behavior is explicit,
and its applicable shared consumers retain their guarantees. Exploratory
benchmarks may inform subsequent tuning; they do not create additional acceptance
gates for this plan.

## Implementation evidence log

Append evidence as work completes using this table; leave unrelated or unexecuted
checks open. No phase is marked complete by a narrower package test.

| Phase/task                                   | Implementation revision | Checks and observed outcome                                                                                                                                                             | Remaining limitations                                                                      |
| -------------------------------------------- | ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| 0; 1 configuration/security                  | `b069568b`              | Inventory and compatibility tables above; root discovery smoke tests across six roles; API-key/TLS authenticated-peer tests; `make test`, `make build-matrix`, `make verify-no-li` pass | General typed settings, aliases, diagnostics and unsupported capability checks remain open |
| 3 selection lifetimes                        | `b069568b`              | Local capture-policy and hunter selection-proof race tests cover equivalent renewal, removal/reintroduction, change/revert and allow-deny-allow                                         | Final queue/send revalidation and durable provenance remain open                           |
| 7 control validation and event offer history | `b069568b`              | Raw control envelope, event control and event spool recovery race tests; omitted legacy offer metadata checked in journal and checkpoint recovery                                       | Pacing, admission, paused event loss progress and broader receipt history remain open      |

The capture/pacing increment (`464dca2a`) adds the following evidence:

| Phase/task                            | Checks and observed outcome                                                                                                                                                                                                                          | Remaining limitations                                                                                   |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| 1 integer resources and null presence | `cmdutil` and `cmd/hunt` race suites cover flag/environment/YAML precedence, explicit zero/null, strict integer types, multiplication/allocation bounds and no-store validation failures                                                             | General aliases, non-count types, JSON numeric normalization and configuration diagnostics remain open  |
| 2; 4 supplied source identity         | Capture, pipeline/captureadapter/grpcadapter and hunter/tap conversion tests preserve supplied interface indices; mixed VXLAN/raw record regression prevents stale link labeling                                                                     | Complete observation scope, original/derived retention, cooked-v2 and link widening remain open         |
| 3 complete match attribution          | IPv4/IPv6 exact duplicates, overlapping/duplicate CIDRs, both endpoints, phone suffixes/duplicates and concurrent TLS fingerprint publication pass hunter/tap race tests; partial revocation retains only surviving proof IDs                        | Effective rule projection, normalization, stream selection and final handoff remain open                |
| 4 all-source startup                  | Ordinary multi-source startup waits for open/filter readiness; open/BPF/install failures roll back all sources; typed sanitized causes preserve `errors.Is`/`errors.As`                                                                              | Uncooperative opener cancellation and uniform shutdown deadlines remain open                            |
| 7 admission and pacing                | Memory/disk/event backlog and initial PAUSE/pending-policy barriers; deterministic SLOW, idle, control, cancellation and reconnect deadlines; actual Hunter changed-policy historical replay/ACK/session rotation; stale captured-producer rejection | Paused event loss-only progress, broader restored receipt history and lifecycle unification remain open |
| 7 identity and receipt repeats        | Registration rejects incompatible assignments before publication; raw race tests repeat exact committed batch/loss receipts while later work is outstanding without custody mutation                                                                 | Arbitrary earlier or cross-stream receipt acceptance is not established                                 |
| 13 increment qualification            | `make test`, `make build-matrix`, `make verify-no-li`; affected hunter/capture/pipeline race suites and tap race suites; affected real all-tag integrations plus LI generated-input path; `make manual-check` and all-edition `make manual` pass     | CUDA checks remain unexecuted; full-plan qualification and remaining phase tasks remain open            |

The capture/pacing manual update passes 47 checks, with German and Catalan each
covering 5,981 current messages. Tests using injected input now provide real empty
PCAP sources, and generated learned-input tests expose their file headers before
gating packet records. They retain real source opening/filter installation and
the production lifecycle instead of bypassing readiness.

The first increment's documentation passes `make manual-check` (47 tests; German
and Catalan each cover 5,949 current messages) and `make manual` for all three
editions. Existing mdBook/Gettext version warnings are nonblocking. The source
changes also pass focused race suites for hunter, connection, hunt command, TLS
utilities, local capture-policy evidence, raw packet controls, event forwarding
and event spool recovery.

The required `make test` suite passes both `go test -tags all ./...` and
`go test -tags li ./internal/pkg/li/...`. `make verify-no-li` passes. The
legacy event-spool recovery test additionally checks actual persisted omission
of offer metadata before conservative replay (journal and checkpoint paths).

`make build-matrix` passes non-CUDA builds, test-package compilation and vet
for the supported role/LI partitions. CUDA link checks remain explicitly skipped
until run on a configured CUDA builder.

### Effective-policy and capture-record increment (`f4bb3bfb`)

| Phase/task                             | Checks and observed outcome                                                                                                                                                                                                                                                                                                                                                                                                                             | Remaining limitations                                                                                   |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| 1 empty-selection and snaplen settings | Hunter CLI/environment/YAML tests cover omitted, explicit allow/deny, invalid/null/type-invalid settings and valid higher-priority overrides. Hunter/tap snaplen tests cover defaults, strict integer surfaces, range and allocation-free rejection.                                                                                                                                                                                                    | General typed values, aliases and configuration diagnostics remain open.                                |
| 3 effective policy and capabilities    | Shared projection and hunter/tap tests cover disabled/exact-target eligibility, unknown source identity, identical/conflicting duplicate IDs, malformed second rules, unsupported active families and preserved desired state. Actual installed paths constrain registration capabilities; explicit empty catalogs stay empty even with RADIUS ingress.                                                                                                 | Full candidate/backend atomic publication and general pattern normalization remain open.                |
| 3 matcher identity publication         | CPU and SIMD regression tests replace prebuilt SIP-user/phone/URI automata and transition automatic AC to linear matching. Removed text cannot acquire a replacement ID or selection proof; prepared CPU matchers swap with their positional maps under the application lock.                                                                                                                                                                           | CUDA device execution is not tested; final transport and durable proof checks remain open.              |
| 3 local tap parity                     | Tap race tests cover exact source binding, central-only versus capture rules, malformed candidate preservation and direct IP selection IDs/proofs even when IP also contributes to kernel restrictions.                                                                                                                                                                                                                                                 | Complete live capture/matcher rollback remains open.                                                    |
| 4 snaplen activation                   | Injected sources test pre-open configuration, invalid/unsupported requests, exact activated-value checks and generation rollback. Requested/effective values are reported per source.                                                                                                                                                                                                                                                                   | Privileged live-device activation is not executed; cooked-v2 and broader provenance tasks remain open.  |
| 4 PCAP record fidelity                 | Shared, unified, rotating and per-call writers retain original/captured lengths and nanosecond timestamps. One-shot/streaming tests round-trip 70,000-byte records through Go/native readers and a 2 MiB record through the Go reader. Explicit output bounds and invalid metadata reject without shortened writes. Timestamp tests reject underflow/overflow/zero Go time before record writes and round-trip both unsigned 32-bit seconds boundaries. | Native-reader qualification above 70,000 bytes is not claimed; link-width/provenance work remains open. |
| 13 operator documentation              | Command/deployment/security guides and English manual describe default-deny migration, exact targets, truthful capabilities, snaplen, output bounds and timestamp precision. German and Catalan translations each cover 6,000 current messages; 47 manual checks and all three manual editions pass.                                                                                                                                                    | Full-plan qualification remains open.                                                                   |

Focused race checks pass for shared filtering, hunter policy/capture/connection,
hunter/tap application publication, command configuration and affected packet
writers. No dependency, signed-wire input or durable storage format changes are
introduced by this increment.

The effective-policy/capture-record increment passes `make GOFLAGS=-p=2 test`
(all-tag and LI suites), `make GOFLAGS=-p=2 build-matrix verify-no-li`,
focused ownership/publication/writer race suites, `make manual-check` and
all-edition `make manual`. CUDA device checks and privileged live capture remain
unexecuted. The rest of this plan remains open as marked above.

### Selected-file alias increment (`10e93377`)

The selected-file layer now recursively combines the four root/hunter alias
families before publishing runtime configuration. Complementary leaves and
identical typed duplicates are accepted; conflicting values, lists or
object/scalar shapes are errors identifying keys without printing values. Both
file spellings receive detached merged objects. This does not introduce new
environment aliases or general scalar parsing; the broader alias task remains
open for environment resolution. `http`, `hunter.http` and `processor` stay independent.

Alias family sections must be objects. Nested explicit null leaves retain their
presence for their owning validators; explicit false/zero remain values. A
previously accepted `hunter: null` without alias data keeps its existing loader
behavior. Adding alias data beneath a scalar/null hunter parent is rejected as an
incompatible shape. Existing contradictory file aliases that previously depended
on separate consumers choosing different values now fail at load time. Explicit
CLI and documented environment values still outrank normalized file values.

`cmdutil` tests and race checks cover recursive merges, duplicate/conflict types,
null ancestors/leaves, defaults and CLI/environment precedence, replacement and
reload of selected files, clone isolation and rejection without partial runtime
publication. A real checked hunter builder test first reproduced rejection of a
complementary shared-policy profile, then passed with merged event analysis,
transport, packet delivery, VoIP and policy settings after replacing the original
pathname. It also verifies independent processor and HTTP namespaces.

The command guide and configuration reference document the aliases and a
complementary example. `make manual-check manual` passes 47 checks and builds all
three editions; German and Catalan each cover 6,003 current messages.

The alias increment passes `make GOFLAGS=-p=2 test` (all-tag and LI suites),
`make GOFLAGS=-p=2 build-matrix verify-no-li`, focused cmdutil and hunter
consumer race tests, and the root configuration hook tests executed separately
under all six role tags. The hook tests observe normalized aliases and sanitized
conflict failures before publication. No dependency, wire or storage format
changes are introduced.

### Transport switches and production preflight increment (`42426f6a`)

Canonical role `insecure` values now reach the checked runtime configuration;
changed CLI flags (including explicit false) outrank documented environment
values, the selected file and defaults. Hunter/watch skip-verification and
tap/processor client-authentication switches use the same checked boundary.
Boolean flags retain their existing names, help types and bare-flag behavior,
but require full case-insensitive true/false. These switches also accept native
YAML booleans; numbers, abbreviations, surrounding whitespace, empty values,
null and collections are rejected when selected. This is not a general boolean
parser migration.

The legacy root `insecure` remains a file-only fallback. Identical valid root and
canonical values are accepted; opposite valid values are a configuration conflict
even under a higher-priority override. Invalid lower-priority leaves can still be
overridden by valid higher-priority settings. Selected-file metadata retains
only parsed valid/invalid boolean states, not raw values or credentials. Direct
Viper fixtures retain their existing supported configuration path without
mistaking bound flag values for file declarations.

Production mode accepts trimmed case-insensitive true/false; unset, empty and
whitespace-only values remain disabled. Other nonempty values produce a safe
configuration error. The legacy boolean production helper fails closed on such
errors. Hunter connection validation and shared TLS builders use the checked
parser. Processor construction validates the existing TLS/mTLS requirements and
configured credentials before managed stores/output; startup rechecks before
recovery/listening. API keys still do not replace the existing production server
mTLS requirement. TLS 1.3 and client verification remain unchanged.

Hunt/tap/process check their transport switches and production policy before
debug startup. Every watch mode uses checked values before TUI/capture setup so
later remote switching retains the same policy. A broader audit of direct gRPC
client constructors, routing reconnects and recovered-event initialization remains
open under the separate task above; this increment does not assert those branches
are already protected.

Focused all-tag and race suites cover helper/CLI precedence, malformed/null input,
selected-file replacement, safe flag errors, namespaced checked-config consumption,
pre-debug failures, every watch mode and server/client credential boundaries.
The root flag regression first observed numeric booleans accepted and now verifies
rejection without flag mutation for hunt/tap/process. The production integration
regression now requires constructor rejection before state-directory creation,
including mixed-case values, rather than allowing construction until Start.
Positive TLS fixtures use real certificates for the earlier credential check.

`make GOFLAGS=-p=2 test` passes all-tag and LI suites;
`make GOFLAGS=-p=2 build-matrix verify-no-li` passes. No dependency, wire or
storage format changes are introduced. CUDA device checks remain unexecuted.
Command/security references and both manual translations describe the migration;
`make manual-check manual` passes 47 tests, covers all 6,022 current messages in
German/Catalan and builds all three editions.

### Typed gRPC client and routing transport policy (`cef061b4`)

Filter/status clients and remote capture (including its legacy plaintext
constructor) now validate production policy before dialing. Upstream and
downstream managers use the same guard before callbacks, pool access,
registration changes and reconnects. Their private immutable transport pools do
not mix configurations. Shared chained RPC interceptors additionally protect
cached clients, new stream requests and outgoing stream sends/close operations.
They do not reload credential files per message or retroactively close receive
streams. These guards supplement early validation; they supply no transport
credentials themselves.

Event-router construction checks configured transport before recovering retained
spools, and new-route admission repeats the policy check. Existing malformed
upstream endpoint errors now precede recovery too. A shared pure endpoint
normalizer retains the existing rule that a plaintext endpoint cannot specify a
TLS server name. Active-upstream processor construction reuses it and validates
configured client credentials before filter, packet/call output, keylog and spool
state. Inactive upstream behavior is unchanged.

This is the existing production plaintext/verification rule, not a new generic
client-certificate requirement. Actual verified TLS 1.3 connections succeed
without a client certificate when the receiving server allows that authentication
profile; production lippycat processor/tap servers keep their existing mTLS rule.
Dependency versions, wire products and retained formats are unchanged.

Resolver-spy tests observe unsafe/malformed constructors rejected before dial.
Real loopback tests cover each management/remote client and cached downstream
raw-client RPCs, including policy changes between calls. Stream tests cover open,
send and close boundaries. Router tests preserve missing destinations and an
already locked recovered spool when configured transport is invalid. Direct
processor-constructor tests leave configured state/output parents absent.
Affected client and full upstream/downstream race suites pass.

`make GOFLAGS=-p=2 test` passes all-tag and LI suites;
`make GOFLAGS=-p=2 build-matrix verify-no-li` passes. CUDA device checks remain
unexecuted. Security documentation and the manual cover the operational behavior;
`make manual-check manual` passes 47 checks, translates all 6,024 current messages
in German/Catalan and builds all three editions. This closes the named typed
client/routing task, not the remaining configuration, lifecycle, scope, resource,
protocol, wire or full-plan qualification tasks.

### Local observation-scope foundation (`58054bc4`)

`observationscope.Scope` now carries validated supplied facts as one immutable,
comparable value. Producer, session, capture epoch, interface name/backend index,
file path/argument/section/interface, IP version and observation domain remain
independently available. Known zero indices/domains and known-empty encapsulation
are distinct from unavailable facts. Ordered typed VLAN, VXLAN and ESP layers
retain their supplied endpoints and identifiers; VLAN TCI retains priority/DEI
as well as its VID. Correlation consumers must deliberately choose their sharing
policy instead of treating every physical fact as a correlation boundary.

Identifiers accept at most 4,096 UTF-8 bytes each and the local encapsulation value
accepts at most 16 layers. Constructors reject invalid/unrepresentable facts
without truncation or value-bearing errors. These bounds describe this local
metadata representation, not packet admission, a decoder nesting limit or a
performance gate. The private ordered encoding is an implementation detail;
accessors return detached layer values. Scope contains no maps, slices or pointer
identity, preserving existing provenance comparisons in SIP byte-range handling.

Local packet/envelope conversions, hunter ordinary/final packet callbacks,
synthesized hunter/tap SIP, tap ordinary/injected batching and local analysis/event
projections retain explicitly supplied scope. Packet-only callbacks use a typed
ancillary stamp; newly synthesized packets own their metadata. A UDP callback
whose stamp differs uses a private metadata view while sharing immutable captured
bytes/layers. Read-only adapters never stamp or clear a borrowed packet. Existing
stamps are a fallback when the new scope field is unavailable. Explicit local
event source facts retain precedence, while missing interface indices and input
paths now survive the local analysis adapter. Reassembly capture marks preserve
different supplied scopes without merging their metadata ranges.

This increment provides the local carrier and its integration seams. It does not
automatically mint a complete scope at every source, recover discarded outer
headers, infer identity from tuples, partition existing stream/fragment/detector
state, or change explicitly shared observation domains. Original/derived view
capture, producer-wide accounting and the remaining state-key migrations stay
open. Scope supplies neither authenticated identity nor selection authority, and
does not populate legacy authorization/domain fields. JSON, protobuf, durable
packet/event and offline event formats are unchanged; those boundaries do not
persist the new local value. No dependency is added.

Focused tests cover comparable equality and every supplied identity fact,
ordered encapsulation and source namespaces, caller/accessor mutation isolation,
representation bounds, adapter round trips/reset, borrowed-packet concurrency,
source precedence, local TLS analysis, byte-range marks, synthesized SIP,
immediate/buffered UDP forwarding and both tap batching lanes. Event
clone/producer projections retain scope; event JSON/protobuf and packet protobuf
remain identical with or without it, and decoding does not invent unavailable
scope.

All ten affected package race suites pass, including local analysis fixtures
requiring loopback access. `make GOFLAGS=-p=2 test` passes the all-tag and LI suites;
`make GOFLAGS=-p=2 build-matrix verify-no-li` passes supported build partitions,
vetting and LI exclusion checks. CUDA device checks and privileged live capture
remain unexecuted. This increment changes no manual content or operator setting;
full source stamping, isolation and shutdown qualification remain open.

### Hunter run ownership and CLI completion (`8ade8c75`)

Each hunter instance now admits one run. Concurrent starts return
`ErrHunterRunning`; a completed instance returns `ErrHunterAlreadyStarted` and
an instance claimed by close returns `ErrHunterClosed`. `Close` during a run
returns `ErrHunterRunning` before reading or closing run-owned resource pointers.
Callers cancel the run, join `Start`, then retry close. Concurrent closes after
construction/completion perform cleanup once and share its original result.
Closing an instance also prevents a later run from acquiring its resources.

The run retains ownership through its final cleanup action. Media maintenance
and the metrics sampler now start only after their unconditional cancel/join
defer is installed, so earlier initialization failures cannot race those workers
against store cleanup. After tracked workers and connection callbacks join,
shutdown proves capture quiescence before closing its buffer or persistent
stores. This avoids accepting the capture manager's timed `Stop` return as proof
that a stalled capture owner has exited. The predecessor transport-owner fence is
unchanged.

The common hunter CLI now receives exactly one result, including successful
completion, from its start hook. Every cancellation path waits for that result
before protocol cleanup or persistent-store release. Normal completion cancels
protocol contexts before their cleanup too. The ordinary command's fixed sleep
and admission-only join condition are removed. A run error arriving during
cancellation remains the returned cause, including the existing
`context.Canceled` result from an interrupted shared-policy startup; cancellation
no longer hides that outcome.

This is an ownership/correctness increment. An uncooperative worker, opener or
capture cleanup can still hold shutdown indefinitely, retaining its owner and
store locks. No drain deadline, total deadline, forced termination or successful
delivery claim is introduced. Bounded shutdown, responsibility reporting,
untracked nested receivers, tap coordination and capture-lifetime analyzer
ownership remain open in phase 6. Store-cleanup errors logged by `Start` still
need the broader terminal-result integration; the retained close result covers
concurrent calls to `Close` itself.

Barrier tests hold real capture attachment cleanup while checking that `Start`
does not finish, active close is rejected and a second raw spool owner receives
`ErrLocked`. Releasing the capture owner allows completion and reopening. Other
tests cover single-run rejection, close-before-start, concurrent closes sharing
one original failure, ordinary CLI cancellation waiting for held nil/error
results, cancellation before protocol cleanup and successful completion without
a signal. These tests use scheduling watchdogs, not shutdown performance gates.

The full all-tag and LI test suites pass with `make GOFLAGS=-p=2 test`.
All five affected hunter CLI/core/capture/connection/forwarding race suites pass,
and `make GOFLAGS=-p=2 build-matrix verify-no-li` passes supported builds, vetting
and LI exclusion. CUDA device/live privilege qualification remains unexecuted.
No wire, retained format, dependency or operator setting changes are introduced.

### Physical capture activation scope (`1a491f2a`)

Hunter and tap now opt into shared capture's local provenance using their
configured hunter ID or local processor source ID. Before any source setup
worker opens a handle, capture validates the node ID and every exact source
name against the local scope representation. Invalid identities and random-source
failures return sanitized readiness errors, preserving the cause and admitting
no partial source generation. The optional internal `SourceNodeID` setting is
not a new CLI/configuration surface; its empty default preserves ordinary shared
sniff/watch capture behavior.

Each invocation creates one fresh 128-bit random capture-activation epoch shared
by its sources. It represents physical handle activation, independently of
reliable-raw custody epochs, event sessions, RADIUS state and authorization.
Actual handle replacement creates a new epoch. Forwarding does not mint or
relabel it. Producer session, observation domain and encapsulation remain
unavailable; neither a fallback zero domain nor an apparent empty tunnel stack
supplies missing knowledge.

Each original input record adds its supplied representable live backend index
and outer IPv4/IPv6 family before fragment reconstruction or decapsulation. The
immutable scalar updates preserve the validated base without allocating/copying
identifiers or introducing a fallible constructor in the packet loop. Absent,
negative and unrepresentable backend indices stay unavailable. Generic libpcap
offline sources record their exact input name and outer family without turning
a file-local interface index into a physical index or inventing argument,
section/interface IDs. This does not add hunter offline replay support.

The retained value and final packet stamp are present before capture observers
or downstream queues can publish the packet. Exact source names remain distinct
from legacy basename display labels. Existing fragment reconstruction may
combine contributors across interfaces; scope describes the input/completing
frame producing that view, not a complete contributor list. This increment does
not preserve discarded outer bytes, reconstruct tunnel layers, isolate analyzer
state or change existing fragment-sharing domains. Wire, JSON and retained
formats still omit the local value.

Tests reject an invalid later source before even the first handle opens, share
an epoch across sources and refresh it on actual invocation replacement, retain
outer IPv6 identity through VXLAN normalization to IPv4, and observe scope/stamp
inside the capture observer and queued records. Scalar-update tests preserve
independent facts and unavailable scope. Generic opt-out and offline fixtures
retain unavailable facts rather than inventing identities. Actual hunter and
tap owner-wiring tests verify their source IDs reach the observer boundary.

All eight affected capture/scope/hunter/tap/analysis package race suites pass;
the focused capture/scope tests also pass with fresh execution. The full all-tag
and LI suites pass with `make GOFLAGS=-p=2 test`.
`make GOFLAGS=-p=2 build-matrix verify-no-li` passes supported builds, vetting and
LI exclusion. CUDA device and privileged live-interface qualification remain
unexecuted. No dependency, manual content or operator setting changes are made.

### Original IP family validation (`e90a1080`)

The source-scope helper requires a corresponding complete outer header and its
declared IPv4/IPv6 version before recording a family. A decoder-created layer
object alone is insufficient: malformed/truncated input can still contain such
an object. Contradictory version nibbles and incomplete headers leave the family
unavailable while retaining supplied physical interface facts. This changes no
packet bytes, parser selection, correlation key or wire product.

Fresh focused capture race tests pass for malformed decoder/header combinations,
ordinary source facts and scope preservation across transforms. The malformed
cases first reproduced the incorrect positive family. Broader source-activation
qualification above remains the preceding increment's evidence.

### Strict hunter event-spool age

Hunter event-spool age now resolves through its checked configuration boundary:
an explicit `--event-spool-max-age` value precedes
`LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_AGE`, then the normalized selected YAML file,
then the existing `24h` default. The root `events.spool.max_age` spelling remains
a file-only alias. Explicit zero remains unlimited retention. Missing canonical
environment bindings no longer leave the documented variable ineffective.

The resolver accepts nonnegative Go duration strings and native YAML integer
zero. Nonzero bare integers, floating-point values, booleans, null values or
ancestors, collections, whitespace, malformed/overflowing values and negative
durations are errors. Valid higher-priority values can override invalid age
leaves. Resolution reads the selected snapshot without rereading a replaced
pathname; selected-file/environment errors identify the setting without echoing
its contents. The checked builder and inherited CLI preflight validate before hunter construction
or an optional debug listener. Broader configuration typing remains open.

Raw duration text is validated before the duration flag normalizes it. Negative
spellings (including minus zero) and nonzero strings that Go truncates to zero
are rejected, so a request such as `0.5ns` or `-0.5ns` cannot silently become
unlimited retention. Genuine zero spellings such as `0`, `0s` and `0.0s` remain
available. Positive parsed durations retain Go's duration semantics; this is not
a broader precision migration. The wrapper preserves the flag's duration type,
help/default/string behavior and value/changed state after a failed set; repeated
binding installs it once.

Direct hunter construction and event-spool opening additionally reject negative
typed durations before acquiring persistent ownership, recovering records or
creating directories. Explicit zero, the existing strict age comparison (retain
at equality, expire after it), exhaustion-policy behavior and overdue-record
recovery remain unchanged. No new expiry-on-open behavior or retained format is
introduced. This is the hunter configuration parser and the shared spool's
invalid-bound guard; other roles' duration parsing is not migrated.

Focused tests cover root/namespaced aliases, defaults/zero, exact precedence,
invalid types/null ancestors/overflow, no pathname reread, actual checked-builder
and pre-debug consumption, direct constructor rejection and spool rejection
before filesystem/lock/recovery effects. Existing spool bytes and ownership stay
unchanged after invalid open. Injected-clock tests retain equality and distinguish
the following nanosecond under both exhaustion policies, preserving unlimited
zero and overdue recovery.

The final full all-tag/LI suites pass with `make GOFLAGS=-p=2 test`; affected
hunter command/core, event-spool and capture race suites pass.
`make GOFLAGS=-p=2 build-matrix verify-no-li` passes supported builds, vetting and
LI exclusion, also rechecking the original-IP-family follow-up. The hunter guide
and both manual translations document the formats/precedence and zero-sentinel
rule. `make manual-check manual` passes 47 tests, translates all 6,026 current
messages in German/Catalan and builds all three editions. CUDA device and
privileged live capture qualification remain unexecuted. No dependency or
wire/storage format changes are introduced.

### Full-width link identity and raw peer boundaries

The shared `layers.LinkType` now retains 32-bit values. Its existing 256-entry
metadata table remains bounded: unregistered values return an unknown name,
unknown layer and an error containing the complete numeric code, rather than
wrapping or indexing past the table. Native DLT setters/compiler entry points
reject values outside their signed 32-bit argument range before native calls.
The public native link getter cannot return an error; a negative native value
remains an unknown full-width value. ARP/DHCP hardware-type fields share the enum,
so their serializers separately enforce their own 16-/8-bit fields before buffer
or `FixLengths` mutation.

Classic PCAP readers extract the low 16-bit link code independently of the
network word's additional information. PCAP/PCAPNG writers validate representable
file codes before emitting headers or advancing interface state. The bounded
file readers retain full-width codes and capture context in both endiannesses,
including compressed/nanosecond classic PCAP. Unknown formats remain opaque;
this increment adds no SLL2 decoder, capture-host interface extraction, transform
framing or advertised capability. TAP/TUN conversion rejects unsupported wide
framing even when the bytes resemble a raw IPv4 packet.

Compact storage is now 2.8 and the differential oracle is version 8. Effective
compact link codes occupy four bytes; original/context codes remain independent
four-byte fields. Generic/hot row codecs, column descriptors, raw scans and
schema fingerprints agree. Completed rows reject file codes above 65535 before
publication, and physical enum decoding rejects them before assignment. Version-2 temporary locator/raw sort keys use reserved
padding for full-width codes and explicitly reject older artifacts. Older
completed caches require rebuilding from source; durable raw/event formats and
signed content are unchanged.

Raw egress checks cover ordinary hunter streams, upstream queue/send and relay
paths, reliable origin/relay streams, and packet subscriptions. Without a typed
receive capability, a value above 255 cannot reach a peer that might narrow it.
Ordinary forwarding counts the whole rejected batch and continues on its usable
stream without pacing admission or starting the RPC timeout. Reliable refusal
establishes no new expected receipt and preserves the exact pending protobuf
bytes across close/reopen. Packet subscriptions return `FailedPrecondition` for
an eligible unsupported batch; excluded hunter batches do not terminate them.
Pure normalized event delivery is unaffected.

Qualification also corrected the earlier packet/event deadline-clock test
adaptations from `464dca2a`: the first SLOW admission is immediate, and later fake-time advances
atomically require a live timer. Stopped-timer notifications cannot advance time
before its replacement is installed. This changes no production pacing behavior.
Concurrent overflow metrics now take the buffer mutex while reading sequence and
atomic-stat snapshots; a read/write/metrics race regression exercises real FIFO
disk operations. The metrics fix does not change retention or disk policy.

Final qualification passes `make GOFLAGS=-p=2 test` for all-tag and LI suites,
plus `make GOFLAGS=-p=2 build-matrix verify-no-li` for supported role/LI builds,
vetting and LI exclusion. Full race suites pass for capture, offline, pipeline
adapters, learned wire, hunter core/capture/overflow/ordinary/reliable forwarding,
processor core/source/upstream, remote capture, PCAP, TUI components, virtual
interfaces and the fork's `layers`, `pcapgo` and `pcap` packages. The initial
forwarding race run exposed the stale fake-timer notification in the earlier
fixture; full packet/event/overflow race suites pass after its correction, and
focused packet/event pacing runs each pass ten iterations. Namespace/private
ownership checks ran outside the sandbox; no live TAP or capture privileges are
claimed.

The schema/operator guides and manual document opaque unknown frames and the
legacy raw-peer boundary. Both German and Catalan catalogs translate all 6,028
current messages. `make manual-check` passes 47 checks and `make manual` builds
all three editions; the pre-existing mdBook/gettext version warning is unchanged.
No dependency was added or upgraded. At this foundation boundary, CUDA device
and Windows native execution were unexecuted; SLL2 decoding/interface/transform
integration and typed wide-link negotiation remained for the following
increment. Broader observation-scope, resource, policy, shutdown and delivery
tasks remain unchecked.

### Cooked-v2 capture and typed raw link width

Linux cooked v2 (SLL2, code 276) now has a registered decoder and serializer in
the vendored capture library. The 20-byte network-order header retains the full
capture-host interface index, reported hardware-address length and stored
address prefix. Short headers and nonzero reserved fields fail decoding;
unsupported hardware or protocol selectors remain opaque. Sparse metadata for
wide registered link codes leaves the public 256-entry legacy table bounded and
preserves unknown full-width identities. Existing cooked-v1 address extraction
also bounds its stored address prefix.

Physical source scope records a nonzero outer SLL2 header index for live and file
inputs. A private live-capture stamp preserves it through replacement views and
packet-only adapters even when local observation scope is disabled. Original
backend metadata is unchanged. File reader/PCAPNG IDB indices retain their own
namespace; header indices are not resolved against the current host, and do not
fabricate file interface, section or argument identities. Tests distinguish
header index 17 from file IDB 2, exercise zero/malformed headers and the maximal
32-bit index, and observe live/file VXLAN output with scope enabled and disabled.
Observation scope remains local metadata; this increment adds no scope wire or
durable schema.

Cooked-v1/v2 IPv4 and IPv6 reconstruction copies the completing frame's exact
cooked and ordered VLAN prefix around the replacement network payload. ESP-NULL
replacement retains the cooked decoder and effective record lengths. Focused
fixtures cover actual fragments, VLAN stacks, address-length variants and
malformed framing. Shared adapters, BPF preflight/offline filtering, packet
details, non-IP event classification, RADIUS and virtual-interface conversion
recognize SLL2. TAP/TUN conversion additionally validates supported cooked
hardware, ordered VLAN framing and the complete corresponding IP header before
extracting or constructing a frame; other unsupported wide codes still fail.

The additive `raw_link_type_bits` field implements the compatibility decision
above across hunter/processor registration, ordinary readiness, reliable and
relay open/readiness, and packet subscriptions. Only omitted/zero, 8 and 32 are
valid; legacy omission remains eight-bit and replies to omitted offers leave the
field absent. Unknown widths, a selection above its offer and post-readiness
capability changes fail before payload admission. Batch checks cover both queue
and actual send/receive boundaries without rewriting payloads. Reliable relays
pin the registration object and generation, preventing unregister/re-register
from reusing an old wider contract even when its numeric generation repeats.
Central reliable forwarding intersects actual upstream readiness; the unprobed
legacy upstream direct fallback remains eight-bit.

Transport matrix tests exercise omitted/8/32 and invalid widths, registration
replacement, mixed-batch atomic rejection, modern/legacy subscribers and actual
verified-TLS central relay routes with upstream registration 32 but readiness 8.
Rejected reliable batches produce neither custody records nor receipts. A
retained SLL2 batch survives narrow-peer refusal and close/reopen, then sends
unchanged to a wide peer with the same content digest. `PacketBatch`, raw
identities, signed receipts and durable formats are unchanged.

Generated message files use protoc 36.2, protoc-gen-go 1.36.12 and
protoc-gen-go-grpc 1.6.2. The tools were checked against their primary release
sources and built/downloaded in task-local storage; the protoc archive matched
SHA-256 `121f6c7afe1d4d0e3ea6aab9432038599250134cbf4474cb1167d2c7decd4278`.
The generation matches the existing plugin versions and does not update runtime
dependencies or global tools. Release sources:
[protoc](https://github.com/protocolbuffers/protobuf/releases/tag/v36.2),
[Go messages](https://github.com/protocolbuffers/protobuf-go/releases), and
[Go gRPC](https://github.com/grpc/grpc-go/releases/tag/cmd/protoc-gen-go-grpc/v1.6.2).

Full affected race suites pass for capture, packet-wire helpers, capture
adapters, event analysis, RADIUS, packet details, virtual interfaces, processor
local source, hunter connection/ordinary/reliable forwarding, learned wire,
processor core/hunter/downstream/upstream and remote capture. The final full
processor and connection race suites include the registration-object fence
regression. The vendored `layers`, `pcapgo` and `pcap` race suites also pass.
Private-store/namespace and loopback integration checks run outside the sandbox;
this does not claim privileged live capture or TAP injection.

`make GOFLAGS=-p=2 test` passes the complete all-tag suite (including the
integration package) and LI package suite. `make GOFLAGS=-p=2 build-matrix
verify-no-li` passes supported non-CUDA role/LI builds, package compilation,
vetting and LI exclusion.

Operator, storage and offline contract guides and the affected English manual
content now describe SLL2, index namespaces and width negotiation. German and
Catalan catalogs each translate all 6,029 current messages. `make manual-check`
passes 47 checks and `make manual` builds all three editions; the existing
mdBook/gettext version warning remains unchanged.

Complete original/derived retention, bounded encapsulation traversal, contributor
scope/reassembly keys and the broader identity/resource/policy/delivery phases
remain open. Historical general ESP cache-update ordering and captured-padding
offset behavior are not qualified by the cooked framing tests. CUDA device and
Windows native execution are not run.

### Strict hunter event-spool byte capacity

Hunter event-spool byte capacity now uses a typed full-width unsigned resolver
before optional debug listeners and checked runtime configuration. Its unchanged
default is 1,073,741,824 logical bytes; explicit zero remains unlimited. The
changed `--event-spool-max-bytes` flag overrides canonical
`LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_BYTES`, then the normalized selected YAML file,
then the default. The root `events.spool.max_bytes` file alias adds no environment
alias and resolution does not reread a changed path.

The shared `Uint64Setting` helper accepts unsigned ASCII decimal CLI/environment
or string values and nonnegative native integer values through the complete
64-bit range. It rejects malformed text, signs, whitespace, prefixes, units,
floats, booleans, collections, null leaves/ancestors and overflow before an
invalid value can become an unintended limit. Native YAML integer spellings have
already been normalized by the YAML parser; the textual spelling checks apply
to CLI, environment and quoted string values. Higher-priority valid values can
replace invalid lower-priority values, including an explicit zero. Existing
platform-`int`/signed resource parsing is unchanged.

The `uint64` flag type, help default and `GetUint64` behavior are preserved;
digit strings with leading zeros are decimal. Failed flag assignments leave the
previous value intact. The typed diagnostic retains only the setting name, and
the hunter's Cobra error handler unwraps pflag's value-echoing wrapper while
preserving the existing security flag handler.

Tests cover root/canonical file aliases, selected snapshot identity, null
ancestors, malformed lower-priority overrides, empty canonical environment,
explicit-zero precedence, native/string maximal values and actual Cobra errors.
All generic and protocol checked builders reject invalid bytes before startup;
the preflight regression supplies an invalid debug address to prove byte
validation precedes listener initialization. Complete `cmdutil` and hunter
command race suites pass. No spool accounting, retention, durable schema,
fingerprint, other-role behavior, dependency or performance gate changes.

Final qualification passes `make GOFLAGS=-p=2 test`, including the complete
all-tag integration package and LI suite, and `make GOFLAGS=-p=2 build-matrix
verify-no-li` for supported non-CUDA role/LI builds, package compilation, vetting
and LI exclusion. Namespace/loopback checks run outside the sandbox. No live
capture, TAP injection, CUDA device or Windows native execution is claimed.

The hunter README and manual explain the byte-limit range, canonical environment
and accepted input types. German and Catalan catalogs each translate all 6,032
current messages. `make manual-check` passes 47 checks and `make manual` builds
and verifies all three editions. The existing mdBook/gettext version warning is
unchanged. Broader strict configuration and later plan phases remain open.

### Common hunter booleans and owned capture settings

Nine common hunter switches now use strict boolean resolution: promiscuous
capture, explicit/heuristic ESP-NULL, legacy disk overflow, event fallback,
non-loopback debug access, DNS notices, inventory and SSH analysis. The changed
flag overrides its documented exact environment variable, then the selected
file, then its existing default. Native booleans and complete case-insensitive
`true`/`false` strings are accepted; numeric/abbreviated spellings, whitespace,
empty environment, null and collections fail before debug/capture/store startup.
Explicit false remains authoritative, including switches whose default is true.
Bare flags, `--flag=false`, the promiscuous `-p` shorthand, help defaults and
`GetBool` behavior are preserved. Typed flag errors use the existing safe Cobra
diagnostic path.

The default DNS-notice switch does not mask the established
`dns.detect_tunneling` or command fallback when the canonical switch is absent;
an explicitly supplied canonical false still overrides legacy true. Fixed
selected-file metadata retains only validated boolean states/invalid markers for
these leaves and their normalized event aliases, without raw value retention or
path rereads. Tests cover both event file spellings, exact environment names,
native/string values, invalid lower-priority overrides, explicit false and
mixed-case inputs across all nine settings.

Owned promiscuous/ESP options now travel from hunter configuration through its
capture manager into each activation. Scalar pointers are detached at ownership
boundaries, and optional nil settings preserve existing shared callers' behavior.
Live sources configure typed promiscuous mode before handle activation; a supplied
false cannot fall back to ambient true, unsupported live sources fail with source
context, and file sources skip the irrelevant mode. ESP loop admission and both
direct/IPv6-fragment normalization paths use the supplied activation policy
instead of the global lazy configuration. No `Viper.Set` publication or new cache
scope is introduced. The event switches project directly into the owned analysis
configuration. Invalid common booleans are tested before debug initialization;
fake source hooks and actual file-backed packet loops verify typed settings,
ownership, unchanged raw configuration and ESP behavior. Privileged NIC
activation is not claimed.

Every protocol hunter now enables the existing common disk-overflow path, so its
inherited flag is functional rather than silently ignored outside generic/RADIUS
capture. The selected directory follows changed CLI,
`LIPPYCAT_HUNTER_DISK_BUFFER_DIR`, selected file and the unchanged
`/var/tmp/lippycat-buffer` default. Non-string, empty and NUL-containing values
fail before startup; path spaces are preserved. An unchanged flag default no
longer masks a selected YAML directory. The shared forwarding backend and
retention are unchanged; reliable raw delivery still rejects legacy destructive
overflow, and event custody retains its independent spool. Existing buffer-open
failure reporting is not broadened into a startup guarantee by this increment.

Complete race suites pass for `cmdutil`, hunter commands, protocol catalog,
hunter core, capture, capture backends and the hunter capture manager. The final
hunter-command race run includes the DNS fallback regression, and the hunter-core
run includes constructor ownership. Capture tests cover authoritative false,
backend hook ordering/failure, typed ESP direct/fragment processing and legacy
nil options. Broader protocol-specific/CUDA-only boolean migration, remaining
configuration types, resource envelopes, policy and delivery phases stay open.

Typed ESP options enforce the existing allowed ICV sizes (`-1`, `0`, `8`, `12`,
`16`) before shared capture allocation/activation and at hunter construction
before persistent state. Ordered offline cursors validate the same typed context
before opening backing files. Unsupported typed requests fail rather than bypass the
legacy configuration's bounds. Independently, the ESP trailer helper uses
subtraction-based length checks, so arbitrary extreme integer input cannot
overflow an addition and index outside the payload. Regressions exercise maximal
and minimal integers, every shared capture entry path without handle activation,
and invalid hunter construction without creating persistent directories. Existing
legacy Viper normalization behavior is unchanged.

Final qualification after the last offline guard passes
`make GOFLAGS=-p=2 test` for the complete all-tag suite (including integration)
and LI suite, plus `make GOFLAGS=-p=2 build-matrix verify-no-li` for supported
non-CUDA role/LI builds, package compilation, vetting and LI exclusion. Full
capture, backend, hunter-capture and hunter-core race suites pass after the ICV
guard; the complete capture race suite also passes after the final ordered
offline check. Namespace/private-store and loopback checks run outside the
sandbox; live NIC/TAP, CUDA device and Windows native execution are not run.

The hunter README and affected manual describe all nine settings and exact
environment names, DNS fallback compatibility, all-protocol ordinary overflow
and directory precedence. German and Catalan catalogs each translate all 6,055
current messages. `make manual-check` passes 47 checks and `make manual` builds
and verifies all three editions; the existing mdBook/gettext version warning is
unchanged. No dependency, durable format, capture limit or performance gate is
added or changed. Remaining plan phases and broader configuration migration stay
open.

### Common hunter strings, source names and validation order

Common identity, interfaces, base BPF, TLS credential paths, debug address and
packet/event mode/profile strings now resolve through changed CLI, exact
documented environment, selected native file value and existing defaults. Native
strings are required; booleans, numbers, collections, null ancestors and NUL
bytes fail with key-only diagnostics. Explicit empty strings remain selected,
including an empty base filter overriding a configured filter. Established empty
profile aliases and case/hyphen normalization remain unchanged. The packet
decoder excludes the two already selected profile/scope leaves, so malformed
lower-priority representations cannot defeat a valid explicit override.

Each of the seven command paths composes protocol BPF from its common candidate
and passes that same candidate into checked runtime construction. It owns its
interface list and does not publish common values through `Viper.Set`. The
canonical `hunter.id` and legacy `hunter.hunter_id` file spellings accept equal
typed duplicates and reject conflicts before publishing a selected file. The
deprecated CLI alias no longer mutates global identity, and supplying both flags
fails before debug setup. Empty selected identity falls back to hostname once in
the checked builder; final identity must fit the existing observation scope.

CLI interfaces retain repeated/comma-separated StringSlice syntax. The exact
environment setting accepts one nonempty CSV record; YAML requires a native
string list. The selected list replaces other sources, including explicit
`any`. Capture and media admission use the same owned normalized names. Legacy
comma-joined entries expand once; exact spaces, order and duplicates survive.
Empty, NUL, invalid UTF-8 and over-bound names fail before capture allocation.
Direct library callers with separately supplied capture sources can still omit
configured live names; file sources and custom device factories retain their
own source facts.

Preflight checks common values, cross-field constraints and TLS credentials
before the optional debug listener. The CLI's established CA-presence rule also
runs before debug setup; the library's system-root policy is unchanged. Full
command and core race suites cover authoritative overrides, candidate reuse,
all seven protocols, final identity bounds, invalid selected values and alias or
TLS failure before debug initialization. Capture race checks include normalized
list ownership and failure before capture generation or queue allocation.

Final `make GOFLAGS=-p=2 test` passes the complete all-tag suite, integration
package and LI suite. `make GOFLAGS=-p=2 build-matrix verify-no-li` passes role/LI
builds, package compilation, vetting and LI exclusion. Cmdutil, hunter command,
shared capture, hunter core and hunter-capture race suites pass. An earlier full
run timed out while observing the expected DNS peer-rejection diagnostic; the
final complete run and core race run pass without changing that test or its
runtime. Private-store, namespace and loopback checks run outside the sandbox.

Broader protocol-local configuration, backend selection, diagnostics, resource,
policy and delivery tasks remain open. This increment does not change dependency
versions, wire/durable formats, capture limits or performance requirements.

The README and manual document exact environment names, defaults, empty values,
ID compatibility and interface syntax. German and Catalan each translate all
6,084 current messages. `make manual-check` passes 47 checks, and `make manual`
builds and verifies all three editions. The existing mdBook/gettext version
warning is unchanged. Live NIC/TAP, CUDA device and Windows native execution are
not claimed.

### IPv4 conflict, expiry and admission boundaries

IPv4 reassembly now compares every overlap before admission. Exact duplicate
intervals with equal bytes and final status consume no additional retention and
do not refresh idle age; same-offset extensions and partial overlaps are admitted
only when shared bytes agree. Conflicting overlap, malformed keyed input
or contradictory final bounds invalidates that datagram, even if the incoming
fragment would also exceed capacity. Valid whole-datagram calls to the reassembly
API supersede old incomplete state with the same key. Four-byte and IPv4-mapped
address representations use the same IPv4 key without changing capture domains.

Validation covers version, addresses, header/option lengths, flags, captured
payload length, non-final eight-byte alignment, nonempty fragments, offsets and
terminal bounds. Complete length uses the actual zero-offset header, including
when that header arrives last. Retained IP addresses, header/options/padding and
payload are detached from decoder/caller storage. The output header comes from
offset zero rather than the completing fragment. A dedicated rebuild serializer
preserves extra option padding, with ordinary header/checksum bytes checked
against the established serializer. Timestamp and link framing still describe
the completing frame; full original/contributor provenance remains open.

Existing limits now reject incoming work without collateral datagram eviction.
Quota rejection leaves admitted state intact; completion, expiry, conflict and
whole-datagram replacement release it. Removed heap slots also clear their
payload references, so unused heap capacity cannot retain discarded datagrams
behind zero gauges. The compatibility capacity-eviction field remains available
but the new admission policy does not increment it. Defaults and per-reassembler
scope are unchanged; aggregate producer reservations and IPv6 bounds stay open.

`AdvanceTime` and insertion share an inclusive idle-expiry boundary under the
same lock. The nondecreasing high-water time prevents backward timestamps from
restoring prior state. Ordered readers advance before BPF for every valid record;
the shared packet loop advances for every visible offline record. Existing
maintenance sweeps do not extend admission lifetime. No packet-age rejection,
persistent tombstone, authorization-clock change or new eviction option is added.

Focused adversarial tests cover equal and conflicting overlaps, same-offset
extension, final-bound contradictions, malformed keyed fragments at capacity,
detached first headers, maximum complete lengths in both arrival orders, exact
expiry, duplicate non-refresh, address representations, quota recovery and heap
reference release. File-backed tests exercise the actual shared capture loop and
ordered cursor, including conflict rejection before semantic output, an ordinary
BPF-excluded record advancing expiry before a backward final fragment, and
first-header padding with completing-frame time. Existing cross-interface,
small-final-fragment, cooked framing and concurrency coverage remains intact.

Complete capture, hunter core/capture-manager, processor local-source and
pipeline race suites pass. Final `make GOFLAGS=-p=2 test` passes all-tag tests,
integration and LI suites; `make GOFLAGS=-p=2 build-matrix verify-no-li` passes
role/LI builds, compilation, vetting and LI exclusion. Affected suites and the
complete test entry point run outside the sandbox for their private-store and
loopback fixtures. Live NIC/TAP, CUDA device and Windows native execution are not
claimed.

Operator documentation now describes rejection, conflict and expiry behavior,
counter units and unchanged limit scope. Historical pre-hardening benchmark
observations are labeled separately from current behavior. The English manual
and German/Catalan catalogs include all five new messages; each translation is
complete at 6,089 current messages. `make manual-check` passes 47 checks, and
`make manual` builds/verifies all three editions with only the existing
mdBook/gettext version warning. No dependency, wire/durable format or performance
gate changes. The remaining plan phases stay open.

### IPv6 shared admission, conflict and lifetime boundaries

IPv6 reconstruction now shares one bounded pool across isolated capture-domain
owners and across input files in each ordered reading pass, including locator
ordering. Datagram slots, retained fragment copies, payload bytes (including
zero-offset extension prefixes) and per-datagram fragments have validated typed
limits. Pressure rejects incoming work without evicting admitted datagrams.
Local snapshots retain per-owner accounting; telemetry reports the shared pool
once. Portable CLI/environment/YAML fragment controls remain open.

Exact duplicates consume no additional capacity and do not refresh idle age.
Other overlaps, contradictory terminal bounds and malformed keyed fragments
release retained content immediately and leave a bounded conflict barrier until
its existing deadline. Atomic fragments reconstruct independently of queued or
invalidated datagrams with the same identifier. Capture with reconstruction
disabled preserves original fragment bytes, including atomic fragments.
Reconstruction owns the zero-offset header, addresses and extension prefix;
nonzero fragments cannot select the output next-header protocol.

A shared nondecreasing clock expires state at the idle deadline before use.
Offline readers use capture time, including BPF-excluded records, rather than
wall-clock maintenance. Scope closure fences late mutations and releases its
reservations without closing siblings. EOF releases an incomplete file's state
before another input is primed. Reconstruction only pairs an outer IPv6 header
with its own extension-chain fragment. General tunnel traversal, the separate
non-atomic ESP path, broader producer reservations and full contributor
provenance remain open; no wire or durable format changes are claimed.

Tests cover shared limits and isolated keys, concurrent owners, quota recovery,
exact duplicates, conflicting overlaps and final bounds, atomic independence at
capacity and behind conflict barriers, owned headers and extension-prefix byte
accounting, inclusive expiry, backward time and closed-owner fencing. File-backed
coverage exercises raw preservation, reconstruction, typed validation before
opening input, shared telemetry and incomplete-input EOF release. Complete
capture, hunter core/capture-manager, processor local-source and pipeline race
suites pass; a final complete capture race run also passes after the locator
reader hookup. `make GOFLAGS=-p=2 test` passes all-tag, integration and LI tests;
`make GOFLAGS=-p=2 build-matrix verify-no-li` passes supported builds, compilation,
vetting and LI exclusion. Live NIC/TAP, CUDA device and Windows native execution
are not claimed.

Operator documentation and the English manual describe defaults, pool scope,
conflict barriers, raw-mode behavior and local counters. German and Catalan
catalogs each translate all 6,094 current messages. `make manual-check` passes
47 checks and `make manual` builds/verifies all three editions, with only the
existing mdBook/gettext version warning. No dependency or performance gate
changes. The remaining plan tasks stay open.

### Configurable scoped SIP scheduling and capture clocks

Hunter and tap now expose positive promotion capacity and idle-time settings,
independent optional port/partial-prefix hints and an owned cleartext port list.
Selected sources follow changed CLI, exact environment, YAML and default order;
malformed types, null/invalid parent structures, explicit zero/negative limits,
overflow, invalid port tokens and malformed CSV fail before debug or capture
startup. Flag failures preserve the previous value and report setting names
without echoing input. Every protocol uses the common hunter candidate or shared
tap source composition. Library callers receive the same validation/defaults
through hunter, capture manager, packet buffer and local-source settings.

The shared pool now stores only scheduling promotions, with a 4,096-flow default
and 120-second idle default. Full starts are packet-local; optional partial TCP
hints never concatenate payloads or track application reassembly. Optional port
hints accept nonempty TCP/UDP payloads only on the selected cleartext list
(default 5060; explicit empty disables matches). Promotion remains scheduling
metadata and supplies no parser, policy or output authority.

A global least-active heap gives deterministic capacity eviction, breaking equal
times by insertion order. Nonqualifying unpromoted traffic does not allocate or
evict state. Expiry occurs inclusively before classification; non-TCP records
also advance the nondecreasing capture clock. Promoted payload continuations
refresh activity; protected ACK/control packets do not. Opening SYN resets state,
SYN-ACK preserves it, and FIN/RST is classified before removal without creating
lasting terminal state. Heap removal clears its backing reference.

Promotion and regular-lane predecessor keys use the same projection. Supplied
node/session/epoch, known versus unknown domain, file identity and encapsulation
remain distinct; physical mirrored interfaces within a supplied domain remain
grouped. File packets also retain their supplied path/argument/interface identity even
when observation stamps omit an argument index. The shared capture loop now
populates file source fields and emitted logical sequence without requiring a
configured provenance node; original contributor provenance remains open. Actual packet-buffer send paths use file
capture time or the injected live clock, and telemetry does not advance either.
This preserves priority fallback, drop attribution and same-scope predecessor
ordering while preventing unrelated domains from blocking or inheriting priority.

Focused tests verify configuration precedence, failed-set atomicity, ownership,
pre-debug rejection, all protocol composition paths, default/optional hints,
no-prefix concatenation, exact expiry, qualifying refresh, SYN/SYN-ACK/teardown,
capacity and insertion tie-breaking, shared budgets and scoped collisions.
Packet-buffer tests cover both send methods, observational telemetry, physical
mirrors, cross-domain predecessors, and expiry by an ordinary UDP record before
a backward TCP timestamp. A file-backed shared-loop test verifies clock choice,
expiry and source fields with no configured provenance node. Existing
priority/fallback/order tests and complete
capture, hunter core/capture-manager and processor local-source race suites pass;
hunter and tap CLI contracts, rendered help and focused race suites also pass.

Final `make GOFLAGS=-p=2 test` passes all-tag, integration and LI suites after the
file-capture clock/source-field fix. `make GOFLAGS=-p=2 build-matrix verify-no-li`
passes supported role/LI builds, compilation, vetting and implementation
exclusion. A final complete capture race suite and focused regression run pass
after source sequencing and stamped-file argument isolation checks. Tests with
network/private-store fixtures run outside the sandbox; live NIC/TAP, CUDA device
and Windows native execution are not claimed.

Hunter/tap command documentation and performance guidance describe the changed
default and optional hints. The English manual and German/Catalan catalogs
include all four revised paragraphs, with 6,096/6,096 current messages translated
per language. `make manual-check` passes 47 checks and `make manual` builds and
verifies every edition with only the existing mdBook/gettext version warning.
Files are formatted and no dependency, wire/durable format or performance gate
changes are introduced. The remaining plan work stays open.

### TCP admission without collateral flush or refused connection retention

General event-analysis connection pressure now rejects the new factory admission
instead of calling `FlushAll`. Existing partial HTTP/TLS/DNS/SMTP/SSH analysis
continues in its admitted connection. Actual creation owns the slot, so unmatched
teardown controls leave no phantom entry and a new-SYN tuple replacement remains
counted after retiring its predecessor. Completion is idempotent and removes only
its own generation. Both directions share the same connection slot.

The native stream pool now accepts nil factory results as explicit refusal.
Refusal clears pending creation markers and wakes waiting lookups without a pool
entry, slab allocation or discard stream. The capture observer preserves nil
instead of wrapping it into a non-nil stream. SIP closed/quota paths use the same
contract while retaining the existing shared CAS limit, worker/rearm lifecycle,
configuration defaults and bidirectional/sharded quota. A refused tuple can retry
when a slot returns. The obsolete SIP discard stream was removed.

`eventanalysis.Stats.ReassemblyRejected` counts refused general admission
attempts, including retries. The existing compatibility eviction field remains
available but quota pressure no longer increments it. Tap's virtual hunter adds
refusals to aggregate analysis-loss status without counting them as raw capture or
forwarding loss. Individual refusal attempts and stream-drop diagnostics do not
establish unique connection or network-loss counts. Separate hunter telemetry and
broader diagnostic requirements remain under their open tasks.

Focused regressions preserve a real split HTTP request while unrelated/repeated
SYNs exceed quota, then complete that request. Coverage also checks reverse
traffic, two-half completion and capacity recovery, tuple replacement plus stale
completion, orphan FIN/RST, and concurrent native refusal cleanup without slab or
connection retention. Actual SIP capture/sharded-engine tests flood refused keys,
verify only admitted native streams survive, preserve shared slot counts, drain,
and retry a formerly refused tuple. A processor status test drives three actual
admission attempts against one slot, observes two analysis refusals, and confirms
raw capture-loss fields stay zero. Focused race checks pass for these paths.

Connection-count correctness does not complete aggregate TCP payload/metadata
accounting or conflicting-overlap interpretation. Application buffer capacities,
per-capture contributors/marks, queued contexts and page-cache retention still
need the separate shared-envelope work. The plan retains those requirements as
unchecked tasks; no connection-count bound is presented as a complete RSS or
payload-byte envelope.

Complete race suites pass for native reassembly, capture, event analysis, VoIP,
pipeline and adapters, processor, hunter core/capture-manager and local source.
`make GOFLAGS=-p=2 test` passes all-tag tests, integration and LI suites. Tests
requiring network/private-store fixtures run outside the sandbox. Live NIC/TAP,
CUDA device and Windows native execution are not claimed.

Performance guidance and the English manual describe rejection, retry, quota
scope and counter units. German and Catalan catalogs include all four new
messages and translate 6,100/6,100 current messages per language.
`make manual-check` passes 47 checks; `make manual` builds and verifies all three
editions with only the existing mdBook/gettext version warning. No dependency,
wire/durable format or performance gate changes are introduced. Remaining
resource-envelope, interpretation, lifecycle and other plan tasks stay open.

`make GOFLAGS=-p=2 build-matrix verify-no-li` also passes supported role/LI
builds, compilation, vetting and non-LI implementation exclusion.

### Native TCP integrity checks and semantic fencing

Production capture now compares incoming TCP payload with native queued and
`KeepFrom` bytes before mutation or delivery. Identical retransmissions remain
nonduplicating. A conflict rejects the entire segment, synchronously notifies its
semantic owner, releases both directions' native pages and retains a failed
connection generation until its normal lifecycle ends. Failed traffic cannot
refresh that generation's age. Payload sequence normalization accounts for SYN
on retransmission, and serial arithmetic handles the full 32-bit wrap boundary.
Keeping live delivery pages now charges their native page count correctly,
and discarding noncontiguous saved pages releases that charge. A regression
checks live retention, gap-triggered saved-page discard and final cleanup against
both per-half and page-cache ownership.

General analysis clears partial HTTP, TLS, DNS, SMTP and SSH state on known
conflict; an integrity failure cannot turn into a successful close-delimited HTTP
completion. Known general framing gaps abort interpretation while existing SSH
directional gap behavior and bounded SIP gap recovery remain intact. SIP fences
both workers and queued message handoffs atomically without joining blocked
handlers in the native callback. A handler already admitted before the fence may
finish; later old-generation handoffs and rearming are refused. Offline SIP uses
the same sticky conflict boundary and permits fresh-SYN recovery.

The generic bounded reader aborts on conflict, known gaps or queue overflow. Its
owned reader closes and joins idle or blocked pumps, releasing queued bytes.
HTTP requires complete supported framing with previews enabled or disabled,
streams discarded body data without retaining a full body, and rejects terminal
integrity errors rather than treating them as ordinary EOF. The concrete reader
return type and HTTP event timing changes are recorded above for compatibility.

Local diagnostics distinguish differing native retained bytes, semantic aborts
and SIP/offline faults from raw capture loss. The virtual hunter reports general
semantic aborts in analysis loss; four-shard coverage verifies native conflict
aggregation. This increment does not complete parser/worker-held comparison,
shared payload/contributor/metadata accounting or remote diagnostic projection.
Those requirements remain unchecked.

Complete affected race suites pass for native reassembly, capture, general event
analysis, VoIP, pipeline and adapters, processor, hunter core/capture-manager,
local source, HTTP, email and TUI, including the final saved-page ownership fix.
Tests cover queued and saved overlap geometry, identical retransmissions,
whole-segment rejection, SYN data and sequence wrap, two-direction invalidation,
failed-traffic aging, teardown and fresh-SYN recovery. Semantic regressions cover
close-delimited HTTP completion, valid contiguous large-packet reconstruction,
known gaps, both SIP workers with blocked handlers, generic queue loss and reader
closure, and HTTP framing with previews enabled or disabled. Checked HTTP body
counts reject integer overflow before mutation without imposing a new byte cap.

`make GOFLAGS=-p=2 build-matrix verify-no-li` passes supported role/LI builds,
package compilation, vetting and non-LI implementation exclusion. Performance
guidance and the English manual describe coverage and its limits; German and
Catalan catalogs translate all 6,105/6,105 current messages per language.
`make manual-check` passes 47 checks, and `make manual` builds and verifies all
three editions with only the existing mdBook/gettext version warning. Live
NIC/TAP, CUDA hardware and Windows native execution are not claimed. No new
dependency, wire/durable format or performance acceptance gate is introduced.

`make GOFLAGS=-p=2 test` also passes the complete all-tag, integration and LI
suites against the final changes. Loopback and private-store fixtures run outside
the sandbox. Remaining parser/worker comparison, shared resource accounting,
telemetry and other plan requirements stay open.

### Sequence-aware general application retention

Strict native preflight now consults an optional application-owned overlap checker
before `Accept`, age refresh, native mutation or byte delivery. The capture
observer forwards the interface explicitly. A sequence-range visitor reports
native scatter-gather containers' actual payload positions, including queued and
saved bytes across wrap. Unknown external implementations get no inferred
sequence. Native conflicts take precedence; local conflict bytes count differences
from the detecting owner once, rather than adding native/application copies.

The general event runtime compares actual incomplete framing bytes after native
pages have been released. Sequence extents use logical offsets that survive
buffer compaction, coalesce contiguous segmentation and release consumed prefixes.
TLS transfers extents for copied handshake payloads before consuming each record;
record headers leave real holes in sequence coverage. Completing a handshake
trims its ranges. No original-payload history or new duplicate payload allocation
is introduced. Incomplete SMTP lines and HTTP/DNS/TLS framing in the general
buffer participate; transformed or header-derived pending state is not claimed.

Generic framing previously shared one buffer and parser state across both TCP
halves. Each direction now has its own state and event endpoint orientation while
one native connection still owns admission, failure and completion. Both directions
share the existing connection framing and TLS handshake byte ceilings. SSH remains
connection-shared, recognizes HTTP prefixes in the correct direction and releases
prospective general bytes/ranges on takeover. Conflict cleanup and normal
completion release both directional owners without releasing a slot twice.

Actual runtime regressions cover delivered SYN payload conflicts through sequence
wrap, identical retransmission, rejection of an overlapping segment's new suffix,
release of already emitted prefixes, fragmented-input metadata coalescing, TLS
payload copied across records (including split handshake headers), completed
handshake release, and opposite directions with equal sequence positions. A
bidirectional HTTP fixture preserves the incomplete request while a reverse
response emits independently; a pressure fixture reaches the exact existing
framing limit across both halves, then aborts both on the next byte. Native and
capture tests cover callback ordering, unknown sequence fallback, duplicate-copy
counter avoidance, saved/queued multipage positions and wrapper forwarding.

Pending header-derived metadata, transformed SMTP previews, SSH parser internals,
generic reader pipelines and SIP workers still need explicit ownership/checkpoint
integration. Their raw-byte provenance and metadata reservations cannot be replaced
by retaining every consumed byte until connection close. Those requirements and
the aggregate accounting task remain open.

Complete affected race suites pass for native reassembly, capture, general event
analysis, VoIP, pipeline and adapters, processor, hunter core/capture-manager,
local source, HTTP, email and TUI. An ambiguous half-sequence-space difference is
rejected as disjoint before negation, avoiding integer overflow on 32-bit hosts.
The focused native regression also executes successfully with `GOARCH=386` and
`CGO_ENABLED=0` outside the sandbox; the sandbox rejects that binary's syscalls.
This verifies that regression, not an entire additional platform qualification.

`make GOFLAGS=-p=2 test` passes the final complete all-tag, integration and LI
suites. One earlier full-suite attempt timed out in
`TestDNSNoticeActualHunterRejectsPeerWithoutNoticeSupport` while waiting for the
processor-selection rejection reason, despite logs showing the required peer
rejection. The affected hunter race suite and the already-started final full-suite
rerun pass it. This records an intermittent status-observation failure; no change
to that test, its deadline or the connection/status path is included here.

`make GOFLAGS=-p=2 build-matrix verify-no-li` passes supported role/LI compilation,
vetting and non-LI exclusion. Performance guidance and all three manual editions
describe the expanded coverage and its remaining boundaries. German and Catalan
catalogs translate all 6,105/6,105 current messages per language;
`make manual-check` passes 47 checks, and `make manual` builds and verifies every
edition with only the existing mdBook/gettext version warning. No new dependency,
wire/durable format or performance gate is introduced. Remaining ownership,
aggregate resource accounting and other plan requirements remain unchecked.

### Pending protocol metadata and SIP parser ownership

General close-delimited HTTP now retains original headers and their sequence
ranges in its existing framing buffer until EOF. A body offset excludes headers
from body preview/length. Header growth, identical retransmissions with new body
suffixes, header conflicts after buffer growth and exact framing-capacity pressure
are checked without a second header-payload allocation. TLS retains five raw
record-header bytes and their positions while copied payload still contributes to
an incomplete handshake. Their payload-end checkpoints survive a record containing
both a complete handshake and an incomplete successor. Header and payload bytes
share the existing TLS ceiling; empty records create no pending evidence. Tests
verify identical/conflicting headers, successor retention, release after completion
and exact-capacity rejection with cleanup.

SSH's compatible positioned feeding and borrowing visitor expose only filled
line/header/packet bytes, excluding duplicated headers and unused allocation.
Native sequence provenance follows bounded split signature recognition, including
SYN payload and wrap, into both parser halves. Pending identification metadata
borrows the existing banner string with fixed sequence and LF/CRLF facts until
terminal output. Tests compare actual retained banner, header and partial packet
bytes after native release, preserve benign retransmissions, avoid comparing
released terminal history, fence both directions, release reservations and recover
on a fresh SYN. Existing SSH roles, HASSH, HTTP-boundary and gap fixtures pass.

Live SIP now keeps sequence/logical-offset ranges over the actual owned SG chunk
copies until semantic admission or discard. Ownership crosses channel/current/
pending chunks, bufio read-ahead, normalized start lines, body reads and rearm
prefix concatenation. Raw consumption checkpoints account for embedded-CR replay
and reset at transport/capture-policy boundaries. Complete messages release input
atomically with handler admission; malformed or missing-Call-ID messages release
without handoff. Preflight fences admission before returning a detected conflict,
while the assembler notification still performs cancellation, diagnostic counting
and queue cleanup exactly once. No payload-history copy is introduced.

SIP worker completion publishes its terminal gate before draining the old queue
under the same lock that serializes rearm. A concurrent publication either lands
in that old queue or observes completion and drains its own send. Cancellation
retains actual lookahead/queue ownership while an admitted callback blocks, then
releases it when that worker exits; a later rearm cannot inherit stale ranges.
Native and parser tests cover queued/body/lookahead conflicts, LF normalization,
embedded-CR replay, positive/capture-policy gaps, malformed input and EOF,
mid-range release, atomic fencing, split rearm probes, reverse/wrapped sequence
positions, unknown external sequence support, cancellation/rearm and publication
races. Existing gap/provenance fixtures are preserved.

Offline SIP also compares live copied-buffer bytes per direction. Logical extents
coalesce contiguous input, survive bounded append/compaction and trim on message
consumption. Gap reset, conflict, EOF and completion clear their ranges. Actual
native tests preserve identical retransmissions with new tails, skip emitted
history, isolate equal sequence positions in opposite directions, count one
conflicting byte, clear both halves and recover only in a fresh generation.

Generic pipe-reader ownership/checkpoints, transformed SMTP preview/session
metadata, its bounded per-session content/contributors and producer-wide payload
and metadata reservations remain open. In particular, new comparison entries do
not prove aggregate allocation enforcement or permit releasing a blocked worker's
actual allocations early. No wire or durable format, configured default or new
performance acceptance requirement changes.

Complete affected race suites pass for native reassembly, capture, general event
analysis, SSH, VoIP, pipeline and adapters, processor, hunter core/capture-manager,
local source, HTTP, email and TUI. New focused SIP cancellation/rearm and publication
race fixtures pass without modifying existing gap/provenance expectations. The
final `make GOFLAGS=-p=2 test` passes the complete all-tag, integration and LI
suites, including the existing peer-capability status test. Loopback and
private-store fixtures run outside the sandbox. Reviews of HTTP/TLS/SSH and SIP
ownership found no remaining actionable defect in this increment.

The performance guide and English manual describe the new boundaries and the
remaining generic-reader/SMTP and aggregate-accounting work. German and Catalan
catalogs translate all 6,106/6,106 current messages per language;
`make manual-check` passes 47 checks, and `make manual` builds and verifies all
three editions with only the existing mdBook/gettext version warning. Live NIC/TAP,
CUDA device and Windows native execution are not claimed. No dependency changes
or extra performance gate is introduced; remaining plan requirements stay open.

`make GOFLAGS=-p=2 build-matrix verify-no-li` also passes supported role/LI
builds, package compilation, vetting and non-LI implementation exclusion.

### HTTP reader and general SMTP transaction ownership

The shared capture adapter now offers an opt-in bidirectional connection with
explicit consumed-range release and an atomic semantic handoff gate. Original SG
copies remain comparable through queueing, pump writes, copied read-ahead and
parser-held metadata. Reverse admission is attempted once per generation. Local
reader closure stops and joins only that half; a known gap, queue loss or conflict
fences both directions. Checked logical offsets reject representation overflow
before wrap, and ordinary EOF still permits final semantic handoff.

CLI HTTP adopts that adapter with separate parser workers and one session identity
for both directions, including server-first capture. The configured worker cap
counts directional workers and serializes reservation with shutdown. Retained
headers and captured body previews remain comparable; discarded body tails and
validated chunk framing release their logical ranges without releasing buffered
lookahead. Handler admission releases only the completed message atomically with
the shared fault check. Safe-reader cancellation interrupts the source and joins
copy, cancellation, parser and pump workers. Replay closes admission and drains
normal EOF before cancellation.

The new typed `HTTPStreamFactoryConfig.MaxHeaderBytes` bounds start lines, headers
and trailers together, defaulting to 1 MiB. Chunk-size lines use an individual bound
rather than a cumulative streamed-body work limit; existing header/trailer counts
remain. This adds a resident metadata limit and does not add a performance gate,
request-method correlation or additional HTTP framing support.

General SMTP now retains original MAIL/RCPT and pending DATA command, header,
framing and body evidence under the existing shared 1 MiB connection envelope.
Oversized pending transactions abort rather than stream unbounded unverifiable
state. Body-size representation is checked before mutation. Replacement MAIL,
RSET, QUIT and local DATA completion clear evidence and transaction fields. The
capture scope and partial flags of retained envelope commands contribute to later
envelope diagnostics and DATA completion; reset releases that provenance too.

Native and parser regressions cover queue/pump/parser retention, release holes,
sequence wrap, exact duplicates with new tails, normalized headers and body
previews, independent directions, local refusal/closure, shared faults, EOF,
near-limit logical counters, concurrent worker admission/shutdown and bounded
headers/trailers. SMTP regressions cover command/body conflicts, many callbacks,
opposite-direction envelope pressure, representation bounds, fresh generations,
field reset and conservative transaction provenance.

Standalone SMTP/IMAP/POP3/multiprotocol reader adapters still need directional
ownership, admission and shutdown integration. Scoped hunter mail-session limits,
producer-wide payload/contributor/metadata reservations and remote integrity
telemetry remain open. The parent ownership and accounting tasks stay unchecked;
no wire or durable format changes are introduced.

`make GOFLAGS=-p=2 test` passes the complete all-tag, integration and LI suites.
Complete affected race suites pass for capture, general event analysis, native
reassembly, HTTP, email, VoIP, pipeline/adapters, processor/local source, hunter
and TUI. Review of shared reader and HTTP cancellation/admission/checkpoints found
no further actionable defect; SMTP review added the transaction-provenance fix
and reset regressions before final verification.

`make GOFLAGS=-p=2 build-matrix verify-no-li` passes supported non-CUDA role/LI
compilation, vetting and non-LI exclusion. `make manual-check` passes 47 checks;
German and Catalan cover all 6,107 current messages each. `make manual` builds and
verifies every edition with the existing mdBook/gettext version warning. No new
dependency, wire/durable format or performance acceptance gate is introduced.
Live NIC/TAP, CUDA device and Windows native execution are not claimed.

### Directional email readers and bounded transaction ownership

Standalone SMTP, IMAP and POP3 factories and the multiprotocol factory now share
tracked directional capture readers, serialized worker admission and joined
shutdown. Admission reserves each directional parser before creating its pump;
refusal returns nil and reverse refusal leaves the admitted half healthy. Worker
wrappers own the active counter until the parser and reader have stopped. Replay
closes admission and drains ordinary EOF before cancellation. One interruptible
buffered reader replaces the former duplicate pipe/copy implementations, counts
original consumed bytes and joins its cancellation watcher and owned source pump.

Multiprotocol routing delegates to the same parser implementations through a
composite handler interface; existing CLI handlers implement that interface.
Typed `MaxPendingBytes` settings default to 1 MiB per pending parser frame or
transaction. The multiprotocol factory also exposes `MaxGoroutines` with its
existing 3,000-worker default. These are operational resource limits, separate
from the still-open shared producer payload/contributor/metadata envelope.

SMTP enters DATA on the client command, retaining raw MAIL/RCPT, DATA, headers and
all body/framing evidence through local completion or explicit reset. Server 354
remains a diagnostic in the server direction. Preview omission/truncation does not
release pending transaction authority; checked body counts reject representation
overflow. Pending transactions and individual lines stop at their configured
bounds without emitting partial DATA completion.

IMAP validates decimal literal sizes without overflow and reads exactly the
original declared bytes, including binary data and CRLF. The literal marker stays
owned through the content handoff, while buffered following responses remain
independently owned. Zero-length literals are valid; invalid, incomplete and
over-capacity literals cannot emit completed content. Header extraction from
complete literals visits individual header lines rather than normalizing the
wire length or swallowing a following response.

POP3 observes client commands synchronously in native delivery order and records
server input watermarks before parser workers run. A delayed greeting cannot
consume a later command. Only actual status responses advance the command queue;
recognized non-status diagnostics do not. LIST/UIDL with an argument are
single-line; RETR/TOP and applicable command forms use bounded multiline framing.
SASL challenges attach the following client continuation to AUTH instead of
shifting later response association, including continuations that resemble a
command. Original command ranges release only after both the client callback and
matching server response have completed. Pending body/header evidence remains
owned through multiline completion, even when preview bytes are omitted.

The command queue and fixed-size capture-order marks have configured bounds;
representation checks precede logical-offset and body-count changes. Those local
limits do not prove shared aggregate allocation or scoped hunter mail-session
limits. The parent ownership/accounting tasks and those independent requirements
remain unchecked. No wire or durable format changes are introduced.

Complete email race checks pass with actual native assemblers, covering both
orientations, separate flows/shared session identity, bounded admission before
pump creation, concurrent shutdown, normal EOF/replay drain, incomplete/conflicting
SMTP content, IMAP binary and zero-length literals, pending raw marker/content
conflicts, exact and over-capacity bounds, and preservation of following responses.
POP3 tests cover command evidence after client diagnostics, raw body/header
conflicts, pipelined single-line LIST and RETR, delayed queued greetings,
non-status diagnostics, SASL continuations and pending queue/content bounds.
Review identified and corrected POP3 status/continuation association before final
verification; a regression preserves the former typed-nil CLI handler behavior.

`make GOFLAGS=-p=2 test` passes the complete all-tag, integration and LI suites on
the final source. Complete affected race suites pass for email, capture, general
event analysis, hunter, processor/local source, pipeline/adapters, TUI and VoIP.
`make GOFLAGS=-p=2 build-matrix verify-no-li` passes supported role/LI compilation,
vetting and non-LI exclusion. `make manual-check` passes 47 checks with all
6,108 current messages translated in German and Catalan; `make manual` builds and
verifies every edition with the existing mdBook/gettext version warning. No new
dependency or performance gate is introduced. Live NIC/TAP, CUDA device and
Windows native execution are not claimed. Remaining plan work stays open.

### Scoped hunter SMTP retention and exact native namespaces

Hunter SMTP packet buffers now belong to one capture-lifetime processor instead
of a package-global tuple map and reuse pool. Typed `SMTPStreamFactoryConfig.HunterBuffer`
settings define session, aggregate packet/raw-byte, per-session packet/raw-byte,
content and idle limits. Defaults are 1,000 sessions, 100,000 packets and 64 MiB
of captured bytes in total; each session permits 1,000 packets, 8 MiB of captured
bytes and 1 MiB of detached content. Idle expiry defaults to 60 seconds. Negative
signed settings fail checked construction before runtime allocation.

The native key now accepts an optional exact `ReassemblyNamespace()` context
string. Existing callers keep the empty namespace; both directions reverse into
the same namespace, while source namespaces remain distinct before native overlap
preflight. Mail supplies observation facts and capture-policy generation, fills
missing supplied interface/file facts individually and removes only physical
interface facts when an explicit observation domain groups mirrors. File,
producer, epoch and encapsulation facts remain separate. Original endpoints and
capture context remain unchanged; no digest collision can merge source identity.

Each admitted native generation owns a private token and callback binding. Its
first original is admitted before workers can observe bytes. Worker admission
remains shared across the processor. A replacement SYN never stages its packet in
its predecessor's store; old callbacks and queued retirement requests cannot drain
or close the replacement. Native retained-page contexts release their temporary
full-packet reference after ingress while preserving immutable capture facts.

A targeted `CloseStream` operation through native, capture and pipeline layers
releases the exact native tuple/namespace without factory admission, synthetic
packets or collateral flushing. Abort hooks enqueue retirement rather than
reentering the assembler. After native pages are released, a bounded failed-owner
barrier retains its session slot and rejects old payload and the same opening SYN
until teardown, a distinct opening SYN or its unchanged idle deadline. Failure
cannot refresh that deadline. Worker/lease reservations survive cancellation,
expiry and replacement until their actual owners finish; child parser contexts
are cancelled after normal EOF draining as well as on failure.

Raw packet and detached forwarding-lease reservations share the same configured
packet/byte limits. Overflow invalidates the affected generation and reports its
held originals plus the refused incoming observation once. Native conflicting
preflight occurs before raw admission, so its rejected incoming original is added
explicitly to the same loss report. No oldest-packet discard or unrelated-session
eviction remains. Expiry is inclusive and precedes refresh; offline capture high
water cannot move backward or advance from background wall time.

The hunter handler uses the parser's complete metadata snapshot rather than an
unbounded, racy tuple-keyed envelope map. It validates content/recipient bytes and
int32 body-size representation before copying or forwarding. No-match/reset is
intentional discard; failed forwarding is counted locally while transport retains
its own loss accounting. The original-PacketInfo forwarding adapter preserves
file/interface/record identity, provenance, original/captured lengths, timestamp,
link type and capture-policy facts through the actual producer boundary. Body
capture is opt-in; default hunter diagnostics no longer print sender, recipient
or subject values. The capture-body switch resolves strict CLI, environment and
YAML values before runtime, retaining explicit CLI false over lower-priority
opt-in and rejecting invalid boolean values without printing their contents.

The broad scoped-mail integration task remains open for declared IMAP/POP3 hunter
modes and common command/event-path integration. Shared producer-wide payload,
contributor and metadata/backing reservations also remain open; local mail limits
do not claim to complete those envelopes. No wire or durable format changes,
external dependency or performance acceptance gate is introduced.

Verification for this increment passes the store, handler, processor, native
namespace, targeted retirement and actual hunter producer-boundary regressions.
The affected email, native/capture/pipeline, hunter, processor, VoIP, HTTP and TUI
packages pass race checks; hunter command configuration also passes its complete
package race suite. After the final source-isolation and CLI precedence fixes,
the full email race suite, `make GOFLAGS=-p=2 test` (all-tag and LI packages) and
`make GOFLAGS=-p=2 build-matrix verify-no-li` pass, including supported build
partitions and vetting. Final review finds no additional actionable defect.
`make manual-check` passes 47 checks with all 6,110 current messages translated
in German and Catalan; `make manual` builds and verifies every edition with the
existing mdBook/gettext version warning. CUDA device/link execution and live
NIC/TAP or native Windows execution are not claimed. Remaining plan tasks stay
open.

### Captured SMTP approval and explicit hunter mode support

SMTP reader factories, the multiprotocol SMTP branch and scoped hunter generations
now share one bounded control observer per native connection. It observes TCP
scatter/gather delivery before parser scheduling, correlates captured commands
and replies and records immutable per-DATA approval decisions. DATA content must
follow its associated captured 354 reply. Missing, rejected, malformed,
contradictory multiline or late approval cannot authorize earlier content. Each
reply binds at its first captured byte, including an explicit absence of a pending
command; later commands cannot inherit earlier partial or multiline replies. A
rejected DATA resets the reader transaction before subsequent commands, while
MAIL replacement and RSET discard the preceding envelope. AUTH continuations are
classified by captured offsets and cannot manufacture DATA/MAIL commands.

A complete dot-terminated DATA snapshot includes unfolded headers and decoded dot
transparency. Original command, content and authorizing response bytes stay owned
for conflict checks until their consumers finish, including the first line of a
multiline 354 reply while its final line has not arrived. The control observer
checks partial-line and descriptor capacity before adding retained state; these
local parser reservations do not replace producer-wide accounting. Completion
means the captured DATA body ended; it does not claim final delivery success.
Held authorizing reply bytes are charged cumulatively across multiline replies
and pending transactions, so repeated short reply lines cannot bypass the limit.

A correctly associated successful STARTTLS reply sets client/server plaintext
cutoffs and drains queued plaintext. Later TLS records cannot become SMTP
commands or message fields. Scoped hunter raw retention stops for encrypted
records; remaining queued plaintext is intentionally discarded only after parser
and admitted forwarding callbacks finish. This transition does not manufacture
an integrity failure or packet loss. Native EOF resolves unavailable approvals,
and failure wakes waiting readers through the existing integrity/cancellation
boundary.
Client bytes captured while STARTTLS awaits its reply fence the generation;
they cannot become plaintext commands after an upgrade rejection.

`hunt email` now defaults to `smtp` and plaintext ports `25,587`. Explicit `imap`,
`pop3`, `all`, IMAP/POP3 port settings, mailbox/command filters and conventional
implicit-TLS ports fail startup. Those modes had all been routed through the SMTP
parser, so accepting their names did not provide working analysis. Existing
configurations selecting them must choose a supported capture path; implementing
the missing hunter analyzers remains required. No new decryption support is
claimed. Supported settings use strict CLI, exact `LIPPYCAT_HUNTER_EMAIL_*`
environment variables, native YAML values and defaults, in that order. Selected
empty/invalid required port or mode values are errors; an explicit empty optional
content selector clears its lower-priority pattern. Explicit false keeps body capture disabled over
lower-priority opt-in. Keyword selection never enables body capture implicitly.
Preflight runs before the optional debug listener as well as before capture and
processor runtime setup. Error messages and normal startup logs do not echo
content selectors or arbitrary BPF expressions.

Reader factories and the hunter now share these SMTP semantics. The separate
general/event SMTP parser, completed-message remote email selection and complete
mail mode integration still require work. The broader phase 10 items stay open;
this increment does not claim packet/event parity, complete contributor ownership,
producer-wide resource accounting or new wire/storage compatibility.

Verification passes native factory and scoped hunter traces for captured approval,
rejected/missing/early/late replies, partial and multiline replies begun before
commands, AUTH continuation classification, folded headers, dot transparency,
reset, scoped approval isolation, STARTTLS cutoffs and premature commands,
multiline reply conflict after parser consumption, cumulative reply capacity and
EOF/shutdown. The multiprotocol SMTP branch uses the same state and its existing
transaction regression now supplies actual server replies. Command checks cover
source priority, typed input rejection, explicit empty selector clearing,
body opt-in, configured BPF ports and unsupported mode rejection through RunE and
inherited preflight. Rendered help was inspected before its snapshots changed.

`make GOFLAGS=-p=2 test` passes the complete all-tag and LI suites.
`make GOFLAGS=-p=2 build-matrix verify-no-li` passes supported build partitions,
vetting and non-LI exclusion. The affected hunt/email/capture/pipeline/hunter/
processor/eventanalysis/HTTP/VoIP packages pass race checks, including a final
complete hunt command race run after the optional-selector clearing adjustment.
The final review findings have regressions and the full email race suite passes
with their fixes. `make manual-check` passes 47 checks with all 6,110 current
messages translated in German and Catalan; `make manual` builds and verifies all
editions, with the existing mdBook/gettext version warning. No dependency,
performance acceptance gate or wire/storage format is introduced. CUDA device,
live NIC/TAP and native Windows execution are not claimed. Remaining plan work
stays open.

### General SMTP event reconstruction and complete native scope identity

General event SMTP reconstruction now uses the same `email.SMTPControl` observer
as directional reader factories and scoped hunter sessions. Its synchronous
parser queries approval rather than waiting for a future packet while holding
the runtime mutex. Native delivery observes control bytes before interpretation;
partial and multiline replies bind at their first byte, and unavailable,
malformed, rejected or late 354 approval cannot authorize DATA. AUTH continuation
offsets cannot become commands. The event path decodes dot transparency, unfolds
headers, resets MAIL/RSET envelope ownership and stops plaintext interpretation
at successful STARTTLS.

Original authorizing reply bytes, sequence extents and conservative capture marks
stay owned alongside client command/header/body evidence until the dependent
transaction completes or resets. A conflicting retransmission of a provisional
multiline 354 reply fences interpretation even after the server diagnostic has
been consumed. Filtered/partial reply provenance contributes to completion;
the final client byte retains the completion timestamp. EOF never supplies
missing authorization or a terminator. Captured SYN/SYN-ACK establishes roles on
custom ports, with a unique known plaintext server port as fallback. Ambiguous
hint-only captures without role evidence remain unavailable. Known HTTP framing
retains precedence over hints inside its body. Implicit TLS port 465 is handled
as TLS, even if bytes or supplied hints look like SMTP.
Late promotion after earlier unclassified payload is refused: otherwise the
control observer would miss bytes that the parser later consumes, allowing
unobserved AUTH or partial replies to acquire incorrect semantics. Reconstructing
bounded eligible traffic before positive protocol classification remains common
pipeline work; the rejection does not claim that integration complete.

Partial control-line copies and control descriptors reserve their share of the
existing 1 MiB connection envelope before allocation, together with retained raw
framing/evidence from both halves and the incoming chunk. The external synchronous
consumer owns reply originals, so the controller does not charge that same raw
allocation twice. Actual consumer completion releases reply descriptors and
reservations without requiring a reader goroutine. Complete producer-wide
preview, folded-header, metadata and allocator backing accounting remains open.

General native reassembly no longer substitutes hashed synthetic endpoints.
Original IPv4/IPv6 and transport flows now reach the native assembler with an
exact local namespace. `observationscope.Scope.LocalKey` encodes every immutable
scope field, including numeric availability flags and the private ordered layer
encoding. General namespace composition additionally retains logical source,
node and capture-epoch facts. Source identifiers are validated before admission;
only one last-source namespace is cached. An explicit observation domain removes
physical interface duplication while retaining logical input, file, epoch,
producer and encapsulation identity. No wire or durable format changes.

This also corrects hunter SMTP namespace construction: generic JSON encoding of
scope facts omitted private `Layer` fields, allowing different encapsulations to
reach the same native overlap preflight despite distinct mail-store keys. Hunter
SMTP now combines the complete exact scope key with capture-policy generation.
An actual two-VLAN, identical-tuple/sequence trace with different MAIL payloads
proves both sessions complete without collateral integrity abort or loss.

Generated original SMTP traces exercise approved, rejected, missing-reply and
STARTTLS cases through raw processor batch ingress and the actual local capture
source using a controlled libpcap stream. They verify completed envelopes,
unfolded subjects, final-byte timestamps and attachment metadata, while ignoring
supplied raw-packet completion metadata. An actual TLS hunter event transport,
authorized event subscription and `smtp.log` test verifies the same positive and
negative behavior without reparsing transported events at the processor. A later
DNS observation supplies the production queue barrier for negative assertions.
Metadata-only legacy event input remains a separate compatibility surface; these
checks do not claim to validate its supplied fields against absent originals.

Completed-message remote email selection, IMAP/POP3 hunter analyzers and broader
selection-lifetime/resource integration remain open. Existing SMTP helper-only
compatibility does not serve as production-path evidence. No dependency or
performance acceptance gate is introduced.

Verification passes the shared controller's caller-budget and external reply
release tests, exact scope-key/namespace tests and native VLAN session isolation.
Focused general SMTP cases cover server-first and custom-port roles, implicit
TLS, AUTH, folded headers, decoded dot transparency, reset/rejection, first-byte
reply association, late classification, retained reply conflicts, scope/partial
union, opposite-half budget pressure and incomplete EOF. The actual hunter TLS
transport/subscription/log test and raw processor/local capture-source parity
tests pass for approved, rejected, unavailable-approval and STARTTLS traces.

After the final late-classification fix, `make GOFLAGS=-p=2 test` passes the all-tag
and LI suites, including the complete integration package.
`make GOFLAGS=-p=2 build-matrix verify-no-li` passes supported build partitions,
vetting and non-LI exclusion. Race checks pass email, observation scope, complete
event analysis (including localhost SSH regression fixtures), capture, pipeline,
hunter, processor, HTTP and VoIP packages. `make manual-check` passes 47 checks
with all 6,112 current messages translated in German and Catalan; `make manual`
builds and verifies every edition with the existing mdBook/gettext version
warning. CUDA device/link execution, live NIC/TAP and native Windows execution
are not claimed. Remaining plan items stay open.

### Completed SMTP selection and transaction contribution ownership

The hunter's scoped SMTP packet path now selects immutable completed envelopes
and unfolded subjects against capture-time ordinary predicate lifetimes. Each
retained contribution owns a bounded snapshot of eligible email predicates,
packet-local IP matches and the global empty-policy lifetime. Completion
intersects message candidates across its actual originals before evaluating the
sender, every recipient and the subject; unavailable fields cannot match a
wildcard. Local content criteria remain conjunctive. Other protocol selectors do
not turn an active remote policy into an empty allow policy. Removal, semantic
replacement, re-addition and local filter replacement cannot revive historical
contributions. At the matcher boundary, an unchanged independent selecting
predicate survives withdrawal of another rule.

The same observed-packet producer rechecks current selection at admission and
sealing, trims withdrawn IDs and retains direct IP versus inherited email
attribution. Original bytes, scope, interface, link type, capture timestamps and
capture-policy generation remain attached; completed email fields overlay
endpoint metadata derived from each original. Ordinary local proofs never become
signed capture artifacts. Existing capture-generation, expiry and signed capture
evidence validation remain in force, after selection attribution is refreshed. Coordinated
policy publication still fences old capture generations, so matcher-local
alternative-survival tests do not qualify continuity across that production
boundary. Preserving independent ordinary selections there remains open.

Selection snapshots are reserved before copying within the existing mail content,
per-session byte and aggregate byte limits. Detached packet leases retain their
snapshot and common-proof reservations until the owner releases them. Intentional
remote nonmatches and withdrawn local lifetimes increment discard accounting
once; actual producer errors keep their separate forwarding-error accounting.
This does not claim producer-wide physical allocation accounting complete.

The capture-ordered SMTP observer now carries client transaction starts and the
first replies to their MAIL/RCPT/DATA commands into completion callbacks. Lower
and upper TCP byte frontiers exclude abandoned envelopes, previous acceptance
responses and future queued transactions. Delayed RSET callbacks discard only
consumed client originals. Coalesced replies to commands within one transaction
remain usable. An indivisible raw packet crossing either transaction boundary
aborts its generation rather than disclosing another transaction under the
selected message. Supporting originals shared by multiple transactions remains
explicitly open, alongside IMAP/POP3 and broader common-pipeline integration.

Actual producer ingress, scoped native SMTP reconstruction, hunter forwarding and
sealed-batch tests exercise unfolded subjects, envelope addresses, remote email/IP
OR, local conjunction, default deny, explicit empty allow, another-protocol-only
policies, original provenance and direct/inherited attribution. Focused lifetime
checks cover withdrawal/re-addition before completion, admission and sealing,
surviving alternatives, local replacement and exact metadata limits. Native
blocked-callback tests queue three transactions and a reset; replacement-envelope,
previous-acceptance and both-direction coalesced-boundary cases protect the
contribution ranges.

Verification passes `make GOFLAGS=-p=2 test build-matrix verify-no-li` against the
frozen source, including the complete all-tag and LI suites, supported build
partitions, vetting and non-LI exclusion. Race checks pass email, hunter,
forwarding, event analysis and processor packages. `make manual-check` passes
47 checks with all 6,114 current messages translated in German and Catalan;
`make manual` builds and verifies every edition with the existing mdBook/gettext
version warning. No dependency, performance acceptance gate, wire format or
durable format changes. CUDA device/link execution, live NIC/TAP and native
Windows execution are not claimed. Broader plan items remain open.

### Qualified SMTP continuity across ordinary policy publication

Ordinary reliable SMTP packet policy publication now preserves pending
contributions when the actual capture restriction is unchanged. The filter
manager supplies separate matcher-only and restart callbacks; the producer seals
prior accepted custody, publishes the matcher and retains the capture generation.
SMTP capture-time proofs continue to intersect and revalidate, so a surviving
independent predicate remains usable while removed, re-added or newly introduced
predicates cannot authorize earlier contributions. Signed capture snapshots still
use their existing authority fence, including equivalent-token installations.

The capture manager compares the effective filter using one processor-exclusion
snapshot, including local base constraints and source targeting. The later
capture-composition correction removes implicit RADIUS widening so application
selectors cannot bypass explicit capture restrictions. BPF branches keep their exact order and
duplicates: libpcap encapsulation primitives can change subsequent decode offsets.
A real libpcap regression proves that VLAN-first and TCP-first OR expressions
select different results for the same generated untagged TCP frame. Their
policies therefore remain distinct rather than being sorted or deduplicated.
Metadata and ID changes with an unchanged ordered restriction remain eligible.

Continuity is explicit and false by default. The scoped SMTP processor opts in
only with a capture-time remote selection provider. Event forwarding, other
retained analyzers and mixed learned/media/RADIUS paths retain their strict
boundaries; older coordinators/restarters retain compatible conservative behavior.
This does not qualify VoIP, generic RADIUS or learned-rule lifetime integration.
The earlier matcher-local-only limitation is resolved for the qualified SMTP
packet path, not for those broader plan items.

Startup now accepts the concrete typed selector catalog instead of requiring
packet-local matcher callbacks from the SMTP processor. The custom declaration
only narrows requested, implemented families and does not enable RADIUS ingress.
Actual email/IP selectors survive finalization with the hunter selection
provider; legacy standalone forwarders claim only kernel BPF. Unsupported
installed or pending policies still fail before capture starts.

A reliable integration test uses the production constructor's automatic
coordinator, protocol catalog, startup capability finalizer, packet producer,
native SMTP reconstruction and durable local spool. It verifies original bytes
and timestamps, surviving attribution, withdrawal/re-addition, no historical
selection by a new rule, unchanged BPF identity, strict unqualified-owner fallback
and changed capture restriction. The test opens neither a physical capture
interface nor a network sender. Filtering regressions cover replay callback
routing, legacy compatibility, update failures and rollback; capture regressions
include RADIUS composition and ordered encapsulation expressions. Broader producer,
cryptographic, transport and parser ownership requirements remain open.

Verification passes `make GOFLAGS=-p=2 test build-matrix verify-no-li`, including
the all-tag and LI suites, supported binary/package partitions, vetting and
non-LI exclusion. Race checks pass hunter, filtering, capture, forwarding and
email; focused catalog/publication/error-path checks pass repeated runs. One
initial full run missed the existing DNS notice status assertion deadline while
the log showed the peer's capability rejection; three isolated repetitions and
the final complete run passed without DNS changes. `make manual-check` passes
47 checks with all 6,115 current messages translated in German and Catalan;
`make manual` builds and verifies every edition with the existing mdBook/gettext
version warning. No dependency, performance acceptance gate, wire format or
storage format changes. CUDA device/link execution, live NIC/TAP and native
Windows execution are not claimed. Remaining plan items stay open.

### Grouped SMTP selection prerequisite

The ordinary SMTP provider now keeps packet-local IP evidence separate from its
completed-message owner proof. The producer evaluates owner alternatives with OR
within each owner and AND across owners, using one application-policy read lock
at acceptance and sealing. An independent original-packet IP predicate remains
eligible when a message owner loses its remote selection, subject to the local
guard and existing capture-authority checks. Empty owner groups do not imply
allow; explicit empty-policy evidence retains its uninterrupted lifetime.

Flat transport attribution is deliberately narrower than ordinary eligibility:
inherited IDs must independently cover every owner of the original. Different
alternatives that jointly select separate owners cannot become a union of
per-consumer claims. This avoids giving each downstream consumer authority over
another owner's bytes. Direct IP IDs remain separate; ordinary process-local
proofs still do not become signed capture evidence. Helper calls with zero or
multiple semantic owners carry flow-only SMTP metadata and preserve caller
metadata and original bytes.

The production native SMTP path still constructs exactly one owner. It continues
to reject raw originals crossing transaction boundaries. Tests supplying grouped
evidence to the actual packet producer verify the algebra, admission/seal
revalidation, attribution, local guard, empty-policy transitions and metadata;
they do not establish native multi-transaction ownership. The detailed
[SMTP ownership plan](smtp-shared-original-ownership.md) retains the required
bounded graph, native classifications, retirement, reservation and production
integration work as unchecked tasks.

Verification passes `make GOFLAGS=-p=2 test build-matrix verify-no-li`, including
the all-tag and LI suites, supported binary/package partitions, vetting and
non-LI exclusion. Focused producer/selection checks and the complete hunter,
email and forwarding race suites pass after the metadata review fix. The change
does not modify manual content, dependencies, wire/storage formats or performance
acceptance gates. CUDA link/device checks, live NIC/TAP and native Windows
execution are not claimed. Native shared-original support and the broader plan
remain incomplete.

### Native SMTP classification and independent control publication

The capture-ordered observer now records bounded semantic ranges for transaction
commands, DATA and associated replies, separate controls, unavailable lines and
encrypted tails. Transaction identity is a client-stream offset within the exact
native generation. Final DATA replies keep that identity after the parser retires
the corresponding DATA decision. Raw originals enter scoped retention before
native callbacks; classifications precede directional reader handoff.

Store-owned metadata reservations charge ledger descriptors, allocated range
capacity and immutable completion views against configured session, content and
aggregate byte limits. Reservations pin their session through parser EOF and
blocked publication, then release during terminal cleanup. This is scoped SMTP
accounting, not complete producer-wide physical-memory accounting.

Separate controls and final replies never inherit email predicates or completed
message metadata. They may publish through their own captured IP or explicit
empty-policy lifetime only when the local selector permits it, with flow-only
metadata and packet-local attribution. Pending message originals retain their
capture-time evidence until completion. Native parser callbacks serialize
publication, and a normal EOF drain covers trailing FINs or unknown lines that
arrive after the last line callback. Mixed control/transaction and shared
multi-transaction originals remain refused; the retained original/owner graph in
[smtp-shared-original-ownership.md](smtp-shared-original-ownership.md) remains open.

Actual producer/native/forwarder tests verify separate controls, local positive
selector refusal, original bytes and capture facts, packet-local attribution,
server-first roles, sequence wrap, mixed-original refusal and late EOF barriers.
Quota tests cover exact limits, aggregate pressure, immutable snapshots and
terminal pins. Affected email, hunter, connection, filtering, forwarding, analyzer
and processor race suites pass. The manual and Catalan/German translations describe
the limited behavior without claiming shared-original support.

The required suite also exposed selection status overwriting a real DNS peer
negotiation rejection with the generic cooldown message. Cooldown now retains the
last failure until the next attempt; deterministic status and cancellation tests
and repeated actual DNS negotiation tests verify the correction. Retry timing,
route choice and negotiation enforcement are unchanged. No wire/storage format,
dependency or performance acceptance target changes are introduced.

Final validation for this increment: `make GOFLAGS=-p=2 test build-matrix
verify-no-li`, the affected package race suite, `make manual-check` and
`make manual` pass. The build matrix caught and corrected a missing build tag on
the new connection status test before commit. CUDA link/device, live capture and
native Windows checks are not claimed. The manual build retains its existing
nonfatal mdbook/gettext version warning.

Review also found header-only ACKs interleaved with pending message originals
could be delayed until after later body packets. Completion now acquires such
predecessors in the same ordered lease, determined under the store lock and
fenced by future/unavailable payload. ACKs do not contribute message evidence;
trailing FINs remain queued behind the final reply. Actual producer tests
interleave ACKs, require every independently eligible original exactly once and
assert increasing original capture sequence.

### Grouped provider, retained graph core and proof custody

The [SMTP ownership subplan](smtp-shared-original-ownership.md) records a verified
bounded grouped provider, allocation-free proof-size preflight and an internal
non-destructive original/owner graph core. The live one-owner path now charges
immutable proof/closure metadata until producer sealing or terminal discard,
including EOF and store shutdown. A process-local release hook transfers with
producer admission, ends before external batch custody, and never crosses the
wire. Producer close fences late callbacks and releases pending proof owners.

Provider tests exercise all-owner local selection, disjoint alternatives,
flat-ID intersection, captured empty-policy and IP branches, withdrawal/re-addition
and final producer guards. Graph tests exercise partial coverage, two/three owners,
completion ordering, immutable metadata, exact quota refusal, reference exhaustion
and live-lease teardown. Native SMTP regression traces still use the existing
one-owner completion path. The graph must now be wired into raw registration,
native range assignment, reply closure and ready acquisition before shared
multi-transaction originals can be advertised. Parent completeness requirements
and native shared-original tasks remain open.

Actual native tests also verify queued proof reservations across EOF and raw-store
shutdown, with final release on successful seal, revocation or producer close.
The internal graph distinguishes completed-message contributors from native-proven
server reply references so a later acceptance reply cannot widen an earlier
message proof. Native activation remains the next integration step.

Validation for this increment: `make GOFLAGS=-p=2 test build-matrix verify-no-li`
passes, including the distributed integration suite, LI tests, supported binary
and package partitions, vetting and non-LI exclusion. The final affected email,
hunter, forwarding, pipeline/adapters, analyzer and processor race suite passes.
Focused graph and native queued-proof regressions pass under race five times.
Manual content is unchanged. CUDA link/device, live capture and native Windows
checks are not claimed.

### Native shared SMTP originals

The [SMTP ownership plan](smtp-shared-original-ownership.md) now records active
native graph integration, replacing completion-only detachment for the qualified
hunter provider. Raw originals are retained once, classified before parser
handoff, and released in capture order after the selected branch's requirements
are met. Shared originals require every relevant message owner or independent
packet evidence, with mandatory local content filters preserved. Shared metadata
is flow-only and flat inherited IDs describe whole-original authority.

Native best-effort and real reliable coordinator/spool tests verify two-owner
client/server originals, three-transaction chains, a single three-replacement-owner
original, server-first roles, sequence wrap, pending owners, disjoint alternatives,
withdrawal/re-addition, new rules, local lifetime replacement and final producer
sealing. Independent selection preserves earlier contributor evidence and uses a
reserved independent-only snapshot across abort. Terminal publication refusal
accounts for an already detached original once. README/manual and ca/de
translations now describe these behaviors.

The prior graph-core-only limitation is superseded by this integration. The
broader multi-transaction item stays open until the remaining native failure,
retransmission/history, blocked-owner, exhaustion and LI matrix is qualified.
General protocol completeness and producer-wide physical accounting remain open.

Final validation for native activation: `make GOFLAGS=-p=2 test build-matrix
verify-no-li` passes on the final implementation, including supported non-CUDA
binaries/package partitions and vetting. The full affected email, hunter,
connection/filtering/forwarding, pipeline/adapters, analyzer and processor race
suite passes. Focused native/coordinator/reliable tests pass under race three
times; independent-copy abort and three-replacement-owner/geometry regressions
pass five times. `make manual-check` passes 47 checks with ca/de 6116/6116 current
messages translated; `make manual` builds and verifies every edition, retaining
its existing nonfatal mdbook/gettext version warning. CUDA device/link, live NIC
and native Windows execution are not claimed.

### Native SMTP retransmission proof lifetime

Identical full and partial retransmissions now recover classification from actual
byte-identical earlier originals, including raw originals held by external
publication. Registering observations in native Accept also covers duplicates
which produce no new reader delivery. Replayed ranges retain the same owner
without changing common contributor evidence; a novel suffix contributes once.
Released raw history cannot be reconstructed from a surviving owner summary.
Independent packet selection remains subject to captured policy and local guards.

Integrity checks now include graph-owned bytes after parser release and while a
producer lease is blocked. A conflicting overlap fences later reader handoffs,
rejects the entire incoming observation and aborts its scoped generation.
Previously admitted external work can return while raw and proof reservations
stay charged. Native tests check exact queued/incoming loss accounting, final
release, original capture facts, capture order, metadata and single custody.
The broader shared-original item remains open for the remaining failure,
exhaustion, callback scheduling and LI matrix in the linked ownership plan.

Validation for retained retransmissions: `make GOFLAGS=-p=2 test build-matrix
verify-no-li` passes, including the full integration suite, LI tests, supported
non-CUDA binary/package partitions and vetting. The affected capture, reassembly,
email, hunter and its forwarding/connection/filtering packages, pipeline/adapters,
analyzer and processor race suites pass. Focused graph, native retransmission and
blocked-publication regressions pass under race three times. Manual content is
unchanged. CUDA link/device, live NIC and native Windows checks are not claimed.

### SMTP rejected DATA and control boundaries

Rejecting the initial DATA command now clears only DATA/header/body state.
Captured sender and recipient evidence stays attached to the same transaction,
including recipients added before another DATA attempt. Earlier retained input
and accumulated pending bytes remain live until transaction completion or reset;
rejections cannot reset the configured resource limit. Native address and subject
selectors now see the complete envelope and publish truthful metadata for its
original contributors. This follows the distinction between an initial DATA
rejection and end-of-data buffer consumption in
[RFC 5321](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.1.1.4).

Actual native hunter tests cover temporary/sequence DATA rejection, retry with an
added recipient, multiline approval, coalesced RSET/replacement MAIL, rejected
DATA followed by a replacement MAIL, and failed STARTTLS followed by valid mail.
Every payload original has an explicit expected outcome under email selection,
independent IP and mandatory local content selection. General SMTP factory and
bounded-reader tests cover the same envelope lifetime and retry accumulation.
Remaining control work includes the broader failure/exhaustion/LI matrix in the
ownership plan.

Native callback scheduling is also verified separately with the existing
publication mutex held before owner resolution while three transactions arrive.
Native coverage advances without callbacks resolving their owners; raw and
metadata reservations remain bounded, and release publishes the eight eligible
originals once in capture order before all accounting drains. This same-package
test uses a bounded fixture provider; actual Hunter producer coverage is supplied
by the native integration tests rather than inferred from that fixture.

Validation for DATA retry/control scheduling: `make GOFLAGS=-p=2 test
build-matrix verify-no-li` passes, including full integration, LI tests, supported
non-CUDA binary/package partitions and vetting. Affected email, hunter and its
forwarding/connection/filtering packages, pipeline/adapters, analyzer and processor
race suites pass. Focused retry/control and deferred-completion tests pass under
race three times. Code review found no actionable defect in this increment.
Manual content is unchanged; CUDA link/device, live NIC and native Windows
execution are not claimed.

### SMTP parser outcomes independent of native FIN

The parser now reports clean EOF, opacity, cancellation, prior fencing or failure
explicitly. A failure fences both directional reader admissions, interrupts their
input and records the scoped store abort before reader cleanup releases retained
input. Native FIN cannot turn a resource/read failure into a successful EOF drain.
Hunter EOF and final graph publication use that explicit result while worker pins
still own the session. Generic and multi-protocol SMTP factories share the same
failure fence without changing worker admission.

Native scheduling tests reproduce the previous FIN-dependent behavior with the
same fully framed over-limit message and verify both arrival orders now report
one parser abort, exact queued-original accounting, no completed-message
selection and complete reservation release. Reader and outcome tests verify
bidirectional fencing/pump exit, pre-close failure reporting, cancellation and
clean partial EOF. This closes the parser-outcome item; remaining control, exhaustion and LI cases
stay open in the ownership plan.

Validation for explicit parser outcomes: `make GOFLAGS=-p=2 test build-matrix
verify-no-li` passes, including full integration, LI tests, supported non-CUDA
binary/package partitions and vetting. Affected capture, email, hunter and its
forwarding/connection/filtering packages, pipeline/adapters, analyzer and processor
race suites pass. Focused parser, native FIN-order and reader-fence tests pass
under race three times. The initial processor race run collided with the all-tag
run because an existing call-completion test uses a fixed temporary directory;
the processor race suite passed when rerun after the overlapping all-tag run
finished, without source changes for that collision. Code review found no material
locking or lifetime issue. Manual content is unchanged; CUDA link/device, live NIC
and native Windows execution are not claimed.

### QUIT stops SMTP interpretation without discarding raw authority

Native SMTP now records a client cutoff at the actual QUIT command and a server
cutoff only when its queued QUIT receives a complete reply. Earlier pending
commands and final DATA replies retain their original association. Replies to
abandoned owners are references rather than new contributor evidence; they
cannot widen completed-message selection. Coalesced and later post-QUIT bytes
are explicitly unavailable for message selection rather than interpreted as new
MAIL/DATA commands. QUIT text inside DATA or AUTH continuation is not a command.

After each cutoff, the existing parser worker drains arbitrary tails in bounded
chunks without allocating SMTP lines or metadata. It retains its reader/store
pin until normal EOF or failure. Terminal graph callbacks use the existing
handoff and publication gates, then release only that chunk's reader range so
earlier authorizing replies remain available to delayed completion. Independent
packet selection keeps its captured policy and local-filter guards; mixed
message/QUIT/tail originals never borrow the message's subject or addresses.
Native capture callbacks continue to classify rather than publish.

Native producer tests verify selected-message/QUIT/tail sharing, coalesced and
separate abandoned envelopes, and forged later subject/address matches under
email-only, independent IP and mandatory local content selection. Earlier valid
singular originals keep truthful email metadata; terminal originals have no
inherited message IDs or email fields. Independent terminal packets seal before
FIN, including seventeen valid IPv4 originals carrying a non-newline binary tail
larger than the default parser line budget. A missing QUIT reply followed by
normal FIN does not restore semantic authority or leak reservations. Generic
factory tests verify multiline reply cutoffs, QUIT inside DATA and AUTH content,
and binary draining. Legacy direct-reader and event-analysis expectations that QUIT permits a
new message have been corrected.

Validation for QUIT termination: `make GOFLAGS=-p=2 test build-matrix
verify-no-li` passes on the final source, including full integration, LI tests,
supported non-CUDA binary/package partitions and vetting. Affected capture,
email, hunter and its forwarding/connection/filtering packages, event-analysis,
pipeline/adapters, analyzer and processor race suites pass. Processor race tests
ran after the all-tag suite to avoid its existing fixed temporary-directory
collision. Focused native QUIT, generic cutoff/drain and event provenance tests
pass under race three times. Code review found no concrete authority, offset,
locking or lifetime defect. Manual content is unchanged; CUDA link/device, live
NIC and native Windows execution are not claimed.

### Accepted SMTP STARTTLS and encrypted raw custody

Successful STARTTLS now uses bounded terminal draining after each direction's
plaintext cutoff. Encrypted bytes never enter SMTP line or message parsing.
Opaque packet admission and normal FIN processing continue through the original
graph; the previous opacity shortcuts could skip later raw packets and prevent
native EOF. Both generic and hunter reader lifetimes now follow actual EOF,
cancellation, expiry or failure rather than synthesized connection completion.

The ordered client cutoff resolves unfinished plaintext owners after earlier
message completions; the server cannot abandon them through read-ahead. Whole
captured encrypted originals may still use independent packet authority, subject
to captured policy, local content guards and final producer validation. They
carry flow-only metadata and no inherited message claims. A mixed plaintext/
STARTTLS/encrypted original remains indivisible and cannot use an earlier
message's fields to expose its tail.

Native producer tests cover role reversal, multiline acceptance, coalesced tails,
forged encrypted SMTP text, subject/address/IP/local branches and truthful earlier
message metadata. Additional traces verify encrypted packet sealing before FIN,
binary input beyond the line budget, cancellation without FIN, unfinished-owner
release before FIN and explicit abort for premature plaintext before acceptance.
The message-only legacy fixture verifies normal EOF cleanup. Broader reset/fault,
resource and LI work remains open in the ownership plan.

Validation for accepted STARTTLS: `make GOFLAGS=-p=2 test build-matrix
verify-no-li` passes, including full integration, LI tests, supported non-CUDA
binary/package partitions and vetting. Affected capture, email, event-analysis,
hunter and its forwarding/connection/filtering packages, pipeline/adapters,
analyzer and processor race suites pass. Processor race tests ran after the
all-tag suite to avoid its existing fixed temporary-directory collision. Focused
native acceptance/premature-input/binary/cancellation/abandonment tests and SMTP
reader/legacy regressions pass under race three times. Code review found no
concrete lifecycle or authority defect. Manual content is unchanged; CUDA
link/device, live NIC and native Windows execution are not claimed.

### Native reset boundaries and detached proof-budget refusal

Actual hunter producer tests qualify RSET plus replacement commands and
replacement MAIL with old responses captured before and after the parser has
abandoned the old owner. The existing reference-only abandoned-reply binding
preserves the later transaction without widening old evidence. Subject/address,
independent IP and local-content branches have explicit original-by-original
outcomes, exact filter attribution, truthful replacement metadata and preserved
capture facts/order. No production correction was needed for these cases.

Native detached-publication tests also qualify proof preflight against content,
session-byte and aggregate-byte limits using a bounded fixture provider. The
refused original is already detached, but proof construction never starts. One
selection-limit abort counts that original and queued successors once, keeps
ordinary control discard separate, and releases every reservation. A same-tuple
session in another capture scope still completes normally. This is focused
resource-failure qualification; other reservation classes, fault transitions,
physical accounting and LI work remain open in the detailed ownership plan.

Validation for reset timing and proof refusal: `make GOFLAGS=-p=2 test
build-matrix verify-no-li` passes, including integration, LI, supported non-CUDA
binary/package partitions, vetting and non-LI exclusion. The email and hunter
(including forwarding, connection and filtering) race suites pass. Focused native
reset/replacement and detached-proof-refusal tests pass under race three times.
Review found no actionable issue. Manual content is unchanged; CUDA device/link,
live NIC and native Windows execution are not claimed.

### SMTP snapshot admission and graph diagnostics

Mail snapshot construction now reserves its raw span, packet slot and bounded
snapshot representation before allocation. Concurrent sessions cannot spend the
same remaining capacity, and abort, EOF, expiry or store close keep an admission
pinned until its external provider returns. Results remain constrained by the
original offer even if capacity becomes available later. Provider replacement
cannot cross an in-flight admission.

Allocation-free sizing in the hunter and local wrapper reserves the actual
snapshot bound; construction repeats the same policy scan and refuses policy
growth beyond its reservation. Legacy providers retain a conservative bounded
fallback. This prevents unused maximum reservations from starving concurrent
native parser metadata. Buffer snapshots also expose retained originals, owners,
unresolved owners, links, ranges, leases and pending shared originals without
content or transaction identifiers. Closed graphs pinned by publication leases
remain visible until release. Native hunter tests verify pending shared ownership
before the second message completes and zero graph retention after completion.

This increment closes the pre-construction snapshot reservation hole. Full
physical backing accounting and the remaining ownership/fault/LI requirements
remain open in the detailed ownership plan.

All-tag native STARTTLS qualification exposed a later batch overtaking an earlier
batch paused during final selection release. Sealing now serializes detachment
through proof release and sink/queue admission, with release outside the batching
mutex. Deterministic sink and memory-queue regressions reproduce the prior race
by blocking the earlier proof release. This preserves native original order
through the producer rather than weakening capture-order assertions.

Validation for snapshot admission, graph diagnostics and sealing order:
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including integration,
LI tests, supported non-CUDA binary/package partitions, vetting and non-LI
exclusion. The complete affected email, hunter (including forwarding, connection
and filtering) and pipeline/adapters race suites pass with `all` tags. Focused
admission/native proof-refusal tests pass under race ten times, forwarding
sealing tests ten times and original STARTTLS ordering tests twenty times.
Snapshot sizing and refusal allocation checks pass. Review found no remaining
actionable issue in these changes. Manual content is unchanged; CUDA device/link,
live NIC and native Windows execution are not claimed.

### SMTP queue capacity and scoped LI task lookup

Mail queue and legacy lease backing arrays now reserve their capacity before
allocation, including the simultaneous old/new arrays used during replacement.
Graph prefix detachment retains the complete original backing charge while any
tail remains; final detachment releases it after charging its existing singleton
bridge lease. Legacy selected/remaining arrays and lease descriptors transfer to
their actual owner, remain charged through termination and release once external
use stops. Updated small-budget fixtures include descriptor overhead while
preserving the original refusal and lifecycle boundaries. Incoming snapshot
headroom refunds retain the actual snapshot charge during queue growth.

Scope-key validation now reads retained identifier/layer encoding byte lengths
without allocating a decoded layer array. Exact VLAN-key admission and
allocation-free sizing are covered. Fixed session descriptors, cloned provenance,
decoder and arbitrary ancillary referents remain separate accounting work.

Actual native two/three-owner outputs also qualify the LI task-lookup boundary
with synthetic task-ID mappings. Disjoint owner predicates produce no shared
per-task claim; a common predicate routes only to its own task, and singular
originals keep their own claims. This fixture uses real emitted provenance and
the real LI manager, without invented VoIP metadata. SMTP LI activation/encoding
remains unsupported; this test does not qualify signed capture authority. The
broader LI requirements remain open.

Validation for queue capacity, scope sizing and task lookup:
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including integration,
LI tests, supported non-CUDA binary/package partitions, vetting and non-LI
exclusion. The affected observation-scope, email, hunter (including forwarding,
connection and filtering), pipeline and adapter race suites pass with `all`
tags. The full email race suite and focused queue lifecycle tests pass three
times; the native shared-original task-lookup regression passes three times
with `all li` and race enabled. Review found no actionable issue in the scoped
allocation and transfer paths. The command README and English, German and
Catalan manual describe the charged queue capacity; `make manual-check manual`
passes, and the built editions contain the translated text. CUDA device/link,
live NIC and native Windows execution are not claimed.

### SMTP common-proof reservations and first-cause diagnostics

Legacy mail common evidence now reserves every intersection before construction,
including the first independent copy. A replacement retains the old charge until
success, rejects malformed or oversized results against its offered bound, and
transfers final evidence into lease selection custody without double charging.
Temporary arrays/proofs release on failure before loss reporting, while external
leases retain successful evidence through termination until release.

The mail buffer snapshot also exposes fixed `abort_reasons` session counters for
its store lifetime. Each session records its first cause once; later faults and
shutdown cannot replace it. Unknown text maps to `other`, and unrepresentable
increments set a sticky saturation flag without wrapping. Classification uses
the original fixed cause before bounded callback rendering, preserving existing
callbacks and truthful diagnostics at small configured budgets. Packet loss and
intentional nonmatches remain distinct. Session/provenance/decoder/ancillary
backing accounting and broader lifecycle/authority requirements remain open.

Validation for common-proof construction and abort diagnostics:
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including integration,
LI tests, supported non-CUDA binary/package partitions, vetting and non-LI
exclusion. Affected email, hunter (including forwarding, connection and
filtering), pipeline and adapter race suites pass with `all` tags. The final
complete email race suite passes three times, including small-budget first-cause
classification and the new common reservation regressions. Review found no
actionable resource-transfer or diagnostic issue. Command documentation and the
English, German and Catalan manual describe proof overlap and counter semantics;
`make manual-check manual` passes, and rebuilt editions contain the translated
text. CUDA device/link, live NIC and native Windows execution are not claimed.

### SMTP session footprint and final retirement

Mail session admission now reserves its descriptor and retained flow/scope text
before allocation under existing session/aggregate byte limits. Immutable shared
scope text is conservatively charged per session, while the parser/proof content
limit remains separate. Refusal neither allocates a session nor advances its
identity. Defaults and wire/storage formats stay unchanged; configured limits
now enforce the previously uncharged footprint.

An intrusive registered-session list replaces the private map, with links inside
the charged descriptor and constant-time membership/retirement. Expiry and close
safely unlink all eligible entries. Session memory remains charged across empty
queues, failed-generation barriers, pending admissions, workers, metadata and
external leases until actual retirement. The new `retained_session_bytes` gauge
is included in retained metadata and total bytes. Stale handles and repeated
termination cannot uncharge replacements. Exact-budget fixtures preserve their
original refusal stages, and native retained-proof checks exclude fixed identity
bytes. Per-packet provenance, decoder, ancillary and remaining backing accounting
and broader lifecycle/authority qualification remain open.

Validation also corrected responder-first STARTTLS fixtures: the SYN+ACK must
acknowledge the opening SYN's sequence byte even when that SYN is captured later.
The old ACK described a different TCP generation, allowing its independently
published original to interleave with the replacement generation. Both the
fixture builder and resequencing helper now preserve the handshake; capture-order
assertions remain strict. STARTTLS and QUIT tests pass 30 repetitions.

Validation for session identity accounting:
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including the main
and LI suites, supported non-CUDA builds and package partitions, vetting and
non-LI exclusion. Affected email, hunter and pipeline packages pass race tests
with `all` tags. `make manual-check manual` passes for the English, German and
Catalan editions, with the new session-accounting paragraph present in rebuilt
output. CUDA device/link, live NIC and native Windows execution are not claimed.

### Abort callback ownership and retained text

First-abort callback text now has an explicit reservation. Recognized reasons
use canonical static literals, so an exhausted envelope cannot require cloning a
label or retain caller-owned backing. Other bounded text reserves content,
session and aggregate bytes before cloning, while queued originals and graph
metadata are still live. If it does not fit, the callback receives the existing
static `session_aborted` fallback. The original first cause still determines the
fixed diagnostic counter; fallback does not rewrite or duplicate that cause.
The existing maximum text-length check remains in effect.

First abort notifications and once-only late hooks pin their session through
callback execution, including static-reason callbacks. At most those two pins
can coexist. Callbacks continue outside the store lock; concurrent End, expiry,
close and other owner releases cannot uncharge their session or dynamic text
early. Deferred cleanup releases every event's pin if an earlier callback
panics, including events the callback loop has not reached. The last owner
releases dynamic text and session identity exactly once.

Raw and ancillary-array copies now use exact-length allocations and copy, so
append capacity growth cannot retain extra slice headroom. The ownership test
uses non-aligned lengths, mutates source bytes/metadata after admission and
checks preserved capture facts and exact capacities. This does not account for
all decoder objects or ancillary referents; the remaining backing work above
remains required.

Focused tests cover exact and one-byte-short content/session/aggregate budgets,
allocation-free fallback, canonical strings under full envelopes, refusal before
abort reclamation, late registration, first cause, blocked hook/loss callbacks,
overlapping notification/late-hook pins, panic cleanup and final retirement.
Targeted race tests pass three repetitions. Independent review found no
additional actionable issue within this change's callback/accounting scope.

Validation for callback ownership and exact-capacity copies:
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including integration,
LI suites, supported non-CUDA binaries/package partitions, vetting and non-LI
exclusion. The complete affected email, hunter and pipeline race suites pass
with `all` tags. No dependency, default, CLI setting or wire format changes are
introduced. CUDA device/link, live NIC and native Windows execution are not
claimed. Broader packet-backing tasks remain open; native operator sampling is
covered by the following increment.

### Native SMTP operator snapshots

Native SMTP now samples its buffer store on the existing 30-second cleanup tick
and once after shutdown cleanup when the active logger enables debug records.
`SMTP buffer stats` contains `phase` (`periodic` or `shutdown`) and the fixed
`buffer_stats` snapshot. Sampling is skipped before walking retained state when
debug logging is disabled or the active level excludes it. Neither snapshot
serialization nor output I/O holds the processor ingress or store mutex.

Snapshots expose pending shared originals, original/owner/link/range and graph
lease gauges, retained-byte portions and cumulative first-abort categories.
Shutdown joins native workers and clears queued ownership before sampling;
external leases or callbacks can still retain bytes and remain visible. Repeated
Close calls do not emit duplicate shutdown records. This is local diagnostic
output through existing `LOG_LEVEL=DEBUG` controls; remote status fields, capture
behavior and wire formats are unchanged.

Tests drive both native cleanup tickers with a deterministic clock, inspect the
actual JSON log, compare complete snapshots with live store state and prove
positive pending/shared and detached graph gauges. They verify queued graph
cleanup before the shutdown sample, retained detached ownership, persistent
fixed abort categories after retirement, disabled/INFO early return, and unlocked
I/O. Private interface/path/epoch/flow/message/owner and arbitrary reason text
cannot appear in these records. Focused race tests pass 20 repetitions.

Validation for native SMTP operator snapshots:
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including integration,
LI suites, supported non-CUDA binaries/package partitions, vetting and non-LI
exclusion. Complete affected email, hunter and pipeline race suites pass with
`all` tags. `make manual-check manual` passes for English, German and Catalan,
and rebuilt editions contain the diagnostic access/cadence and shutdown ownership
text. CUDA device/link, live NIC and native Windows execution are not claimed.
Broader original-backing and lifecycle/authority requirements remain open.

### Carried original identity reservations

Retained mail originals now have a private owned-packet descriptor carrying their
raw and identity byte charge. The descriptor wraps the existing independently
cloned decoder packet; it does not retain the capture backend's source packet or
change decoded views, link types, capture metadata, selection or wire output.
Identity covers that descriptor, cloned interface/source-path text and immutable
scope text from both the explicit packet-info carrier and recognized packet
stamp. Each carrier is charged conservatively even when it shares equal text.

Admission validates identifier bounds and raw-plus-identity arithmetic before
provider budgeting, selection snapshot construction or retained cloning. Identity
uses existing session and aggregate byte envelopes, appears in retained metadata
and total/admission bytes, and stays outside the parser/proof content envelope.
Reservations remain live through blocked provider calls and terminal cleanup.
Cloning now runs while original, snapshot and queue backing are still reserved;
commit transfers their existing charges into queue/selection ownership without
an uncharged allocation interval.

Discard, queue cleanup, legacy classification and graph acquisition use each
original's carried charge. Exact identity metadata transfers to detached leases
and releases with their final ownership, even after abort or shutdown. Mixed-size
originals no longer rely on raw-length reconstruction at these boundaries.
Existing budget fixtures include identity only in the owning envelopes and
preserve their content limits, refusal stages and zero-retirement checks.

Focused tests qualify exact and one-byte-short budgets, pre-provider refusal,
allocation-free sizing, cloned source text/raw bytes, explicit/stamped/equal and
different scope carriers, mixed discard/detachment, graph abort, blocked budget
callbacks and final retirement. A synchronous construction probe verifies the
admission reservation remains charged while clone code reads source data.
Complete decoder, provenance, ancillary and RADIUS backing accounting remains
open; this change establishes the carried charge and reserves source identity.

Validation for carried original identity reservations:
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including integration,
LI suites, supported non-CUDA binaries/package partitions, vetting and non-LI
exclusion. Complete affected email, hunter and pipeline race suites pass with
`all` tags, including the construction reservation probe. Focused original
identity race cases also pass three repetitions. `make manual-check manual`
passes with complete current Catalan/German translations and the new paragraph
verified in all three rendered editions. Defaults, selectors, decoded views and
wire formats are unchanged. CUDA device/link, live NIC and native Windows
execution are not claimed. Remaining decoder/provenance/ancillary/RADIUS backing
and broader lifecycle/authority qualification stay open.

### Provenance and ancillary container backing

The carried original charge now includes the provenance descriptor, its complete
cloned source path, the packet ancillary array and the original/effective
provenance ancillary arrays. The two capture-info records and scalar provenance
facts remain intact. Ancillary arrays use exact-length independent allocations,
even when their source arrays alias each other. Provenance path length has no
new representability default: existing byte envelopes govern full preservation.

A capture-owned allocation-free helper accounts recognized scope, policy and
interface-index stamps. It charges their fixed descriptors and scope text for
every reference, including repeated/shared carriers, without inspecting unknown
values or treating a stamp as authorization. Source arrays/descriptors detach;
immutable stamps and unknown element referents keep their existing semantics.
Unknown referents remain an explicit incomplete accounting/ownership requirement.

Internal identity-only ledger names now describe original metadata. The same
existing session/aggregate byte envelopes reserve it before provider budgeting,
selection construction and retained cloning, outside the parser/proof content
limit. Pending admission and detached legacy/graph leases keep the entire charge
through cancellation, abort and shutdown until actual final release. No new
settings, public gauges, defaults or wire/storage formats are introduced.

Focused tests cover exact and one-byte-short budgets, full provenance values and
paths, aliased source arrays, immutable stamps and preserved unknown referents,
allocation-free sizing, pre-provider refusal, blocked provider shutdown, both
lease paths, graph abort and final retirement. Capture tests independently prove
all recognized descriptor/text charges, repeated references, unknown exclusion
and no allocation. Complete decoder, unknown ancillary referent and RADIUS
backing accounting and broader lifecycle/authority qualification remain open.

Validation for provenance and ancillary container backing:
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including integration,
LI suites, supported non-CUDA binaries/package partitions, vetting and non-LI
exclusion. Complete affected capture, email, hunter and pipeline race suites pass
with `all` tags. `make manual-check manual` passes, current Catalan/German
translations are complete, and the new paragraph is verified in all three
rendered editions. No dependency, setting/default or wire format changes are
introduced. CUDA device/link, live NIC and native Windows execution are not
claimed. Unknown ancillary referents, complete decoder/RADIUS backing and broader
lifecycle/authority qualification remain open.

### Attached RADIUS observation backing

SMTP original admission now includes attached RADIUS observations in its carried
metadata charge before provider callbacks or cloning. The allocation-free size
walk uses checked arithmetic for the observation/message descriptors, packet and
attribute bytes, vendor attributes, NAS arrays/values, direct/inherited criteria
and every owned text field. Immutable address zones are conservatively charged per
reference; runtime time locations remain shared. No new limits are introduced.

A separate retained-clone API preserves all observation values and nil/empty
slices while giving text and every mutable slice independent, exact-capacity
backing. Existing general-purpose RADIUS cloning remains unchanged. The mail
clone runs under its existing live admission reservation. Its charge stays outside
the parser/proof content limit and follows queue, discard and detached legacy or
graph custody through cancellation, abort and shutdown until final release.
Cloning carries evidence without granting selection authority.

RADIUS tests cover all graph fields, independent aliased input, exact capacities,
nil/empty preservation, overflow and allocation-free sizing. Mail tests cover the
additional charge, source mutation isolation, one-byte-short refusal before
providers/queue allocation, exact admission outside the content limit, blocked
provider shutdown and both detached lease paths with final zero retirement.
Unknown ancillary referents, complete decoder backing and broader lifecycle and
authority qualification remain open.

Validation for attached RADIUS backing:
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including integration,
LI suites, supported non-CUDA binaries/package partitions, vetting and non-LI
exclusion. Complete affected RADIUS, capture, email, hunter and pipeline race
suites pass with `all` tags. `make manual-check manual` passes with complete
Catalan/German translations; the new paragraph is verified in all three rendered
editions. No dependencies, settings/defaults or wire formats change. CUDA
hardware/link, live NIC and native Windows execution are not claimed. The broader
ownership and authority tasks remain incomplete.

### SMTP preview encoding limits and diagnostic content

SMTP now sanitizes each body line while appending to the bounded preview. The
configured byte limit applies to the resulting UTF-8 text, including replacement
characters, rather than an intermediate raw prefix. Complete code points are
preserved; content that cannot fit sets `BodyTruncated`. Contiguous invalid byte
runs retain the existing single-replacement semantics. Sanitization does not
allocate a fully expanded intermediate string. Observed body-size accounting,
explicit capture opt-in, and original capture bytes remain independent. Existing
peers receive the same metadata fields; previews at invalid or multibyte cutoff
boundaries may become shorter. Keyword matching uses the resulting bounded
preview, without gaining access to omitted content. No wire format changes.

The legacy packet-oriented email processor no longer logs sender/recipient
values on selection success or rejection. Its routine debug records retain the
operation, fixed command name and numeric response code. Native SMTP already uses
content-free buffer diagnostics. No sensitive-output flag or new default is added.

Completed-message assembler tests exercise opt-out, exact and overflowing ASCII,
valid multibyte boundaries, invalid runs and replacement expansion, literal
replacement characters and newline exhaustion. Native hunter processor tests
verify preview limits, capture opt-in and body counters while forwarding the
unaltered original. Packet-processor tests inspect actual debug records for both
matching and rejected inputs and forbid content fields and sentinel addresses.
Broader parser/header allocation and ownership qualification remains open.

Validation for SMTP preview encoding limits and diagnostic privacy:
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including integration,
LI suites, supported non-CUDA binaries/package partitions, vetting and non-LI
exclusion. Complete affected email, hunter and pipeline race suites pass with
`all` tags. `make manual-check manual` passes with complete Catalan/German
translations, and the preview paragraph is verified in all three rendered
editions. No dependency, setting/default or wire format changes are introduced.
CUDA hardware/link, live NIC and native Windows execution are not claimed.
The broader implementation, ownership and authority requirements remain open.

### SMTP preview line fidelity and immutable local content policy

Preview line separation now follows observed body lines rather than accumulated
preview bytes. Leading empty lines therefore remain part of the normalized
preview and consume the same configured byte limit. No new state or setting is
introduced. Preview text, truncation and observed body-size accounting reset per
transaction, including a truly empty body following a truncated one. Original
packet bytes and capture metadata remain unchanged.

Completed-message assembler tests exercise leading/consecutive/trailing empty
lines, exact newline exhaustion and disabled capture. Native processor tests
verify the same byte/size facts and same-session transaction resets. Actual local
keyword selection admits a retained prefix, rejects a suffix beyond the preview
limit and rejects a body-only keyword when body capture is disabled. Negative
cases wait for final intentional-discard counters, rather than a quiet-period
sleep or cancellation that might mask incomplete parsing.

`NewContentFilter` now copies all seven configuration pattern arrays into owned
storage and builds its keyword matcher from that snapshot. Subsequent source
array edits cannot change an installed local policy or introduce an uncoordinated
selection lifetime. Explicit replacement remains the supported update operation.
All-group tests prove old/new configuration isolation; native capture tests
mutate a subject-pattern source after commands are captured and verify both the
surviving original match and refusal of the new caller-only pattern, preserving
original bytes and intentional-discard/loss distinctions.

These changes do not complete the broader decoded backing, ancillary ownership,
parser allocation or signed-authority work.

Validation for preview line fidelity and immutable local content policy:
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including integration,
LI suites, supported non-CUDA binaries/package partitions, vetting and non-LI
exclusion. Complete affected email, hunter and pipeline race suites pass with
`all` tags. Focused preview cases pass ten repetitions and the combined
preview/policy regression cases pass three. Independent review found no
correctness issues in the copied arrays or native discard barriers.
`make manual-check manual` passes with complete Catalan/German translations and
the new paragraph verified in all three rendered editions. No dependencies,
settings/defaults or wire formats change. CUDA hardware/link, live NIC and native
Windows execution are not claimed. Broader ownership, parser allocation and
authority requirements remain open.

### Fresh memory hierarchy samples and explicit availability

Compatibility decision: keep `HunterStats.memory_rss_bytes` (8) and
`memory_limit_bytes` (9), and add `memory_rss_available` (44) plus
`memory_limit_state` (45: unavailable=0, unlimited=1, finite=2). The zero enum value
is unknown/unavailable for older senders. Old peers ignore the additive fields;
new processors preserve them through heartbeat, status and topology, clearing them
when an older sender supplies a replacement sample. Positive legacy values retain
their existing display behavior; missing availability does not establish a known
zero or an unlimited hierarchy. No durable format or transport negotiation changes.

The shared collector rereads Linux RSS, membership, mounts and applicable visible
ancestor limits on each sample. V1 memory membership takes precedence on hybrid
hosts, and v1 ancestors contribute only when `memory.use_hierarchy` enables their
accounting. V2 uses the minimum applicable visible `memory.max`. Root/subtree
mapping is validated without guessing an unrelated namespace mount. RSS validates
kB units and checked multiplication. Missing/malformed/permission failures clear
their independent values; measured zero, finite zero and unlimited remain distinct.
Debug diagnostics report changing failure causes without repeating an unchanged
failure every tick. Unsupported non-Linux RSS remains unavailable; Go `runtime.Sys`
is no longer labeled resident memory. V1 limits in 32-bit userspace remain explicitly
unavailable because kernel word size cannot safely be inferred from Go int width.
RSS and v2 sampling are unaffected by that limitation.

The source rules follow the kernel's [v2 hierarchy documentation](https://cdn.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html)
and [v1 hierarchy accounting](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v1/memory.html#hierarchy-support).
Hidden ancestors are outside the visible measurement. These are sampled limits,
not free-memory or process-specific memory reservations. The existing sampling
interval, display thresholds and node-health rules do not change.

Tests cover refreshed membership/mount/limits, ancestor minima and v1 applicability,
hybrid hosts, unavailable/unlimited/finite-zero states, RSS zero and failure,
malformed/escaped/outside-hierarchy paths and independent failure clearing. Status
checks follow actual hunter snapshots, tap source snapshots, processor status and
topology, remote conversion and all TUI topology entry points. TUI checks separate
measured zero from unavailable and suppress utilization without a valid denominator.
Broader CPU failure, counters, health and offline-source work remain open.

The generated management schema retains the baseline generator versions:
[protoc 36.2](https://github.com/protocolbuffers/protobuf/releases/tag/v36.2)
and [protoc-gen-go 1.36.12](https://github.com/protocolbuffers/protobuf-go/releases/tag/v1.36.12),
checked as current stable releases. Tools were built/extracted into task-owned
temporary storage; the protoc archive digest was verified against official
release metadata. Existing project runtime dependencies remain unchanged.
Wire tests round-trip finite zero, unlimited/unavailable and future enum values,
and simulate an older sender omitting the additive fields without losing legacy
numeric values.

### Offline-source integration prerequisites rechecked

Phase 11 remains open. The current ordered-stream/repeated APIs heap-merge
capture timestamps, reject backward times and permit unlimited repeats with
zero; they do not implement finite argument-order hunter replay. Reuse the
cursor/readers through a sequential visitor with frozen reader budgets, source
provenance independent of optional backing storage, and high-water expiry.
The current PCAPNG reader still rejects multiple sections/interfaces. Hunter
capture uses live interfaces, and hunter completion waits on cancellation;
finite replay needs source-result publication plus processing/transport drain
barriers before shutdown. Queue closure alone does not prove final transport
handoff. The existing event runtime has expiry/EOF/reset hooks, but replay must
also disable live expiry and coordinate per-pass state reset. Adding file flags
without these boundaries would not complete the source implementation.

Memory implementation evidence lives in
[the Linux sampler](../../internal/pkg/sysmetrics/memory_linux.go) and its
[deterministic fixtures](../../internal/pkg/sysmetrics/memory_linux_test.go),
[wire compatibility tests](../../api/gen/management/memory_status_test.go),
[processor status/topology tests](../../internal/pkg/processor/resource_metrics_test.go),
[tap source snapshots](../../internal/pkg/processor/source/resource_metrics_test.go),
and [TUI availability cases](../../internal/pkg/tui/components/nodesview/memory_availability_test.go).
Explicit new availability metadata takes precedence over leftover numeric fields;
legacy fallback applies only when availability/state are absent and both legacy
numbers are positive. A final complete TUI race run qualifies that distinction.

Validation for fresh memory samples and availability:
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including integration,
LI suites, supported non-CUDA binaries/package partitions, vetting and non-LI
exclusion. Full affected management-schema, sysmetrics, hunter stats, processor,
remote-capture and TUI race suites pass with `all` tags. A final complete TUI race
run passes after tightening explicit-unavailable versus legacy numeric fallback.
`make manual-check manual` passes with complete Catalan/German translations and
the new paragraph verified in all three rendered editions. Windows/amd64 sysmetrics
cross-compiles; Linux/386 fixture tests cross-compile and execute successfully on
the current 64-bit host outside sandbox seccomp. This does not claim native Windows
or 32-bit-kernel execution. The ordinary sandbox's managed-storage owner check and
32-bit execution filter required authorized test execution in the normal host
context; those reruns passed. CUDA hardware/link and live NIC checks are not claimed.
No runtime dependency, setting/default, durable-storage or authority format changes
are introduced. The status schema adds only the documented compatible fields.
Broader CPU failure, counters, health, parser ownership and offline integration
requirements remain open.

### CPU sample integrity and collector ownership

Linux CPU sampling reads the process clock rate from `AT_CLKTCK` in
`/proc/self/auxv`, validating native word size, framing, terminator and a unique
positive rate. It no longer guesses 100 ticks per second. Process counters parse
command names containing closing parentheses, reject malformed/negative values
and check the user/system sum before addition. Read failures, counter regressions
and nonpositive elapsed intervals invalidate the baseline and report unavailable
CPU. The next valid observation establishes a new baseline; a subsequent valid
interval produces usage. Measured zero and raw usage above 100% remain valid.
Short successful intervals retain the earlier baseline instead of repeatedly
preventing a usable observation window. Real collection uses Go's monotonic time
subtraction; the existing 500 ms minimum and one-second collection period remain.
CPU, capacity and memory availability remain independent.

Collector start/stop operations serialize generation ownership. Repeated starts
keep one worker, stop cancels and joins the active worker, and restart clears both
the published snapshot and platform baseline before a replacement starts. Parent
cancellation also permits a replacement after its worker has exited. Snapshot
reads and final sample publication remain possible while stop waits for a blocked
sample; a replacement cannot overlap its predecessor. Known cancellation prevents
another timer-triggered sample.

Evidence: [CPU parser and sample fixtures](../../internal/pkg/sysmetrics/cpu_sample_linux_test.go)
cover native and synthetic 32/64-bit auxiliary vectors in both byte orders,
malformed/failed reads, checked addition, counter regression, short intervals,
measured zero, multi-core usage, recovery and independent metric availability.
[Collector lifecycle tests](../../internal/pkg/sysmetrics/collector_lifecycle_test.go)
block real sample publication to verify concurrent start ownership, stop joining,
restart snapshot reset and parent cancellation. Broader telemetry coherence,
wall-clock publication, health, counters and offline-source work remain open.

Focused validation: complete sysmetrics, hunter-statistics and processor-source
race suites pass with `all` tags. Collector ownership/restart/cancellation cases
pass 20 race-enabled repetitions. Windows/amd64 sysmetrics cross-compiles;
Linux/386 CPU and collector fixtures cross-compile and execute on the current
64-bit host outside sandbox seccomp. This does not claim native Windows or
32-bit-kernel execution. `make manual-check manual` passes with complete
Catalan/German translations and the new CPU paragraph verified in all three
rendered editions.
No runtime dependency, setting/default, wire or durable-storage format changes
are introduced. CUDA hardware/link and live NIC checks are not claimed.

Required repository validation also passes:
`make GOFLAGS=-p=2 test build-matrix verify-no-li`, including the full integration
and LI suites, supported non-CUDA binary/package builds, vetting and non-LI
implementation exclusion. The broader Phase 12 sampling/coherence and health
items remain unchecked; this increment closes CPU sample validity and collector
generation ownership only.

### Complete hello framing, canonical JA3S and explicit retries

Compatibility decision: existing TLS metadata fields and transport encoding are
unchanged. `VersionRaw` now consistently retains the hello's wire legacy version;
`Version` independently describes the advertised/selected version. TLS 1.3 JA3S
therefore uses 771 for a wire legacy version of 0x0303. Canonical JA3S retains all
server extension IDs in wire order; its former client-style GREASE exclusion was
incorrect. Affected stored fingerprints and `tls_ja3s` rules need regeneration;
no silent dual matching or reinterpretation of retained signed data is added.
Already stored observations are not rewritten. Mixed-version analyzers can still
produce earlier fingerprints; update analyzing capture and processing peers for
consistent new observations. The existing handshake-type string
identifies `HelloRetryRequest` without new schema fields. Older consumers that do
not recognize that string can retain it as metadata; updated consumers explicitly
exclude retries from successful correlation and TLS-event establishment.

The shared parser validates entire hello/base and extension framing before
publishing selectable fields. Session IDs, nonempty even cipher vectors,
nonempty compression vectors, enclosing lengths and extension uniqueness are
checked. SNI lists, groups, point formats, signature algorithms, ALPN and
supported-version vectors must consume their complete bodies with valid element
sizes. Server SNI acknowledgments must be empty, and server ALPN carries exactly
one selected protocol; validated server ALPN also reaches the existing metadata
field. Unknown extension bodies, including opaque ECH, remain framed but
uninterpreted. Invalid hellos return no metadata, so a valid SNI prefix cannot
survive a malformed suffix. Valid older hellos with absent/empty extension vectors
receive JA3/JA4 or JA3S fingerprints. Both packet-local and reassembled parsing
reject invalid record versions. Stream handshake records enforce the TLS
plaintext length bound; invalid record framing stops the affected direction
rather than inventing another boundary by scanning through bytes.

HelloRetryRequest uses the RFC random marker through a shared helper. Its own
wire JA3S remains selectable, while tracker completion, ServerHello counts,
TLS-event establishment and final decryption-key initialization await an actual
ServerHello. A later ClientHello and final ServerHello remain usable. This does
not add full TLS endpoint negotiation validation: opaque extension semantics,
offer/selection agreement and authentication are not inferred from a fingerprint.
Packet-local hunter field selection remains packet-local; broader stream-aware
selection, authority and contributor ownership remain open.

Primary references: [TLS hello/extension framing and retry marker](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1),
[optional older extension vectors](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.4.1.2),
and canonical JA3S [Python](https://raw.githubusercontent.com/salesforce/ja3/master/python/ja3s.py)
and [Zeek](https://raw.githubusercontent.com/salesforce/ja3/master/zeek/ja3s.zeek)
recipes, [SNI acknowledgments](https://www.rfc-editor.org/rfc/rfc6066.html#section-3)
and [ALPN replies](https://www.rfc-editor.org/rfc/rfc7301.html#section-3.1). The independent reference regression was corrected specifically for
server GREASE retention; literal raw inputs and digest fixtures qualify that
change separately from implementation-versus-reference comparisons.

Evidence: [hello validation fixtures](../../internal/pkg/tls/hello_validation_test.go)
cover duplicate known/unknown/GREASE types, every enclosing/truncated base vector,
recognized extension length mismatches and empty/odd/trailing element lists,
no-extension fingerprints, negotiated versus legacy versions, canonical server
GREASE retention and client JA3/JA4 ordering. The
[shared retry marker tests](../../internal/pkg/tls/hello/retry_test.go) check every
mutated byte, prefix and oversized input. Existing literal fingerprint vectors
and differential implementation/reference cases remain exercised.
[Hunter selectors](../../internal/pkg/hunter/tls_hello_selection_test.go) verify
actual packet matching and IDs, including no surviving SNI from malformed suffixes
and selectable retry JA3S. [Stream producer tests](../../internal/pkg/eventanalysis/tls_hello_validity_test.go)
exercise every TCP split for valid/invalid hellos through local and transported
packet inputs, retransmission, invalid record boundaries and retry transport
metadata/event conversion. [Correlation](../../internal/pkg/tls/tracker_hello_test.go)
and [decryption](../../internal/pkg/tls/decrypt/hello_retry_test.go) preserve a
pending hello across retry and accept a later ClientHello/final ServerHello.

Focused checks and complete affected TLS/decrypt/hello, event-analysis,
protocol-metadata and hunter race suites pass. The initial full run exposed an
existing retention-budget fixture using oversized 32 KiB plaintext records;
that fixture now uses valid 16 KiB records while retaining its exact aggregate
capacity, empty-record ownership and overflow assertions. Its focused and race
checks pass. `make manual-check manual` passes with complete Catalan/German
translations and both new operator paragraphs checked in rendered editions.

Final review also preserves directional isolation: malformed TLS record framing
clears and stops only the affected half. Later bytes cannot revive its parser,
while an independently valid reverse hello can still produce its own event.
The reverse-direction fixture checks both release of the stopped half's retained
state and surviving JA3S evidence. Shared hello builders are available to every
parser build partition; CLI aggregation assertions retain the CLI/TUI build tags.

The same directional stop applies to an oversized declared handshake: later
continuation records cannot be relabeled as a new hello after discarding its
prefix. Completed malformed hellos increment the existing invalid-analysis
counter while emitting no selectable fields. The direction-isolation fixture
checks both invalid record headers and oversized declarations followed by
plausible continuation hellos, with valid reverse JA3S still surviving.

Final validation: `make GOFLAGS=-p=2 test build-matrix verify-no-li` passes against
the final reviewed sources, including full integration and LI tests, every
supported non-CUDA binary/package partition, vetting and non-LI implementation
exclusion. Full affected TLS/decrypt/hello, event-analysis, protocol-metadata and
hunter race suites pass after the oversized-handshake directional-stop fix.
The manual and translations pass as recorded above. No dependency, setting,
configured default, schema or durable-storage format is added or changed.
Fingerprint corrections and mixed-version behavior are the compatibility changes
recorded above. CUDA hardware/link and live NIC execution are not claimed.
Broader stream selection, contributor ownership, full protocol integration,
offline replay, transport guarantees and telemetry tasks remain open.

## HTTP framing and RADIUS lifetime increment

HTTP packet metadata, native readers and serial event analysis now use the same
validated complete headers, framing precedence and strict chunk grammar. Header
count is checked before allocating split descriptors; Content-Length overflow
errors omit captured values. Chunk previews validate the entire bounded message
before allocating only the configured preview. Fixed-length previews exclude a
coalesced next message. Informational, 204 and 304 responses do not consume body
bytes. Native and event paths stop a malformed direction rather than scan for a
new start line; the opposite event direction can continue independently.

Hunter HTTP settings now reach BPF, packet processing and content filtering with
explicit flag/environment/YAML precedence, including explicit clearing and false
values. Positive body keyword matching requires capture opt-in and respects the
preview limit. Nonempty keylog file/pipe configuration fails before setup. These
changes do not complete original-packet stream selection: packet-local unknown
payload forwarding, remote canonical selectors, captured HEAD/CONNECT association
and native bidirectional upgrade control remain open. Independent native workers
cannot obtain upgrade authority from their parsing order; the serial event path
can suppress both directions after a parsed 101 response. Broader HTTP checklist
rows stay open for those missing behaviors.

The hunter owns its RADIUS capture processor and lends it to successive transport
managers. Standalone forwarding managers retain their own processor lifecycle.
Production-path tests replace managers while forwarding encoded packets and
verify ordinary/compound direct evidence, inherited response references, current
policy revision/removal checks, ambiguity, malformed counters and per-key bounds.
Explicit capture boundaries and supplied source namespaces prevent inheritance
across captures. Reopening capture for changed processor exclusions also advances
the boundary after old-reader join, so potentially missed competing requests
cannot leave a falsely unique response association. An unchanged processor peer
preserves running capture and its epoch. DNS/SIP/mail lifetime work remains open
separately.

Framing and body semantics follow [RFC 9112 section 6.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3).

Validation passes: `make GOFLAGS=-p=2 test build-matrix verify-no-li`, affected
HTTP/eventanalysis/protocolmeta/command/hunter/forwarding race suites, and final
HTTP/capture race checks. Focused RADIUS race tests also cover the final
exclusion-reopen path in hunter, capture and forwarding. `make manual-check manual` passes all 47 manual-tool tests and builds English, Catalan and German;
both translation catalogs cover all 6136 current messages. The new HTTP chapter
content is present in each rendered edition. CUDA hardware and live NIC
execution are not claimed. The broader implementation plan remains in progress.

## Captured HTTP association and DNS boundary increment

Native HTTP readers and serial event analysis now share a connection-owned
controller that observes sequence-positioned bytes before directional workers or
semantic output. Every captured request participates independently of display
filters. A response binds the request available at its first captured header
byte; a later request cannot acquire an earlier partial response. Informational
responses retain that queue head, HEAD responses consume no body, and captured
successful CONNECT/101 transitions stop HTTP interpretation in both directions.
Post-CONNECT/Upgrade client bytes stay bounded and pending until the captured
response resolves the transition; denial resumes them with original timestamps,
sequence positions and conservative header provenance.

Exact request header bytes remain comparable after request publication until the
request and dependent response have both completed their semantic handoff.
Conflicting retransmissions fence later publication. Partial/filtered request
flags accompany derived response identity without changing response completion
time. Terminal, directional abandonment, EOF and shutdown paths retire authority
without claiming incomplete bodies completed. Native owner admission uses the
existing configured worker budget even after a worker exits; header-byte limits
remain separate from aggregate control metadata and temporary projection charges.
Bodies stream past the control observer without whole-body retention.

The CLI handler uses captured association before output filtering; its legacy
tracker only records output statistics and cannot manufacture response authority
from session-name parsing or worker order. Display tracking can be disabled
while retaining framing correctness. Event analysis keeps committed HTTP control
ahead of later SMTP/TLS/SSH hints. In particular, a CONNECT request alone no longer
releases bytes for TLS interpretation without a captured response granting a
transition. This is an intentional correction to earlier prospective detection.

The existing hunter packet-mode DNS tunneling analyzer retains its evidence over
transport-only reconnects. Real source replacement, including processor DNS
exclusion changes, resets the detector after old-reader join. Old queued packets
still yield metadata but cannot seed the new detector. Disabled or stopped
analyzers do not rearm. This does not implement missing DNS request/response
tracking, raw TCP DNS reconstruction, canonical event notice debounce, or general
source-scope propagation.

The broader HTTP hunter stream-selection row stays open: original contributor
retention, remote canonical selectors, positive-selection ordering and packet/event
handoff still require integration. The combined DNS/RADIUS/SIP/mail lifetime row
also stays open. No hardware capture or CUDA qualification is claimed.

Validation passes: `make GOFLAGS=-p=2 test build-matrix verify-no-li`, affected
HTTP/eventanalysis/DNS/hunter/forwarding race suites, final inherited-provenance
and abandonment event tests, three core-control race repetitions and ten final
native HTTP race-suite repetitions. Owner-retirement assertions join final worker
cleanup before checking released admission and run outside the factory mutex.

`make manual-check manual` passes 47 manual-tool tests and builds every edition.
Catalan and German each cover all 6137 current messages; the updated HTTP and DNS
paragraphs are present in English, Catalan and German HTML. The implementation
plan remains active beyond these verified increments.

## Association scope isolation increment

Stateful DNS notice evidence/debounce, DHCP/NTP association, connection accounting
and inventory now use the same normalized source identity as native TCP streams.
The private association key retains supplied producer/session, capture epoch,
file identity, observation domain and ordered encapsulation facts. Explicitly
equivalent mirror domains share physical interfaces while independent capture
identities remain separate. Internal association identifiers are opaque hashes;
private namespace components are not added to public provenance.

Invalid source identity does not enter a shared empty/default association bucket.
Stateless metadata remains available, while connection/service/inventory and
DNS/DHCP/NTP inheritance fail closed. Native TCP admission still reports its
existing single invalid-source diagnostic.

Verification: focused normal and race checks with `cli` tags cover every supplied
scope fact, known-zero versus unavailable facts, mirror equivalence, actual DHCP
and NTP exchanges, DNS evidence/debounce, private-key nonserialization and invalid
source state rejection. The complete `eventanalysis` race suite also passes with
`cli` tags. This is a focused increment; aggregate observation/selection checklist
items remain open until their other consumers are verified.

The ongoing HTTP event integration audit found an additional boundary requirement:
`analyzeEvents` dequeues before acquiring `eventMu`, so visible-queue draining
alone cannot exclude a previously dequeued packet from a replacement runtime.
Event analysis needs capture-generation admission and completed-message selection
before HTTP service/file publication, preserving independent connection/inventory
behavior. Packet-mode stream-selection work does not prove this event-mode
requirement; the broader HTTP integration task remains open.

## Shared HTTP original-owner handoff increment

The existing native HTTP factory/reader/control path is now available to the
hunter build. An optional capture-context observer receives synchronous native
ranges before reader delivery, exact completed-message ranges including body and
trailers, directional framing stops, integrity faults and final joined ownership
closure. Optional retained-original overlap comparison fences the same native
interpretation, and post-handoff release checkpoints run only after parser custody
has released completed bytes. Shutdown joins workers before closing observers,
including capture ending without native EOF.

Verification: the complete shared HTTP race suite passes with `cli` tags; focused
observer/shutdown tests also pass ten race repetitions. Tests cover split chunked
messages with trailers, coalesced message boundaries, retention refusal before
publication, capture-side malformed framing, external retained-overlap fencing,
post-handoff checkpoints and exact-once terminal closure without EOF. The
specialized hunter HTTP package compiles. This is the reusable handoff boundary;
packet retention/selection and command wiring are still being integrated, and the
HTTP completeness checklist remains open.

## Retained HTTP hunter packet integration increment

`hunt http` now installs a capture-owned retained processor through the shared
native HTTP factory, before cached policy validation. It reconstructs eligible
TCP bytes before positive field selection and uses configured server ports for
role/framing decisions. HTTP source namespaces retain the normalized observation
scope, capture-policy generation and local-filter generation. This implementation
uses strict generation separation; it does not opt into policy continuity.

Original retention reserves raw/known metadata and immutable selecting snapshots
before copying. The ownership graph covers every captured TCP payload byte with
completed message owners, including body/chunk/trailer framing. Every owner must
pass local filters; grouped remote evidence must select the whole original.
Independent original-local IP or explicit empty-policy evidence can select
unavailable HTTP payload only without local positive content filters. A failed
independent probe preserves original order and later message selection. Early
independent release retains charged snapshot contributions until their semantic
ownership closes, without creating released raw retransmission history.

Completed host/URL selection uses canonical authority and escaped path/query
views. Missing fields cannot satisfy positive wildcards; conflicting absolute
request-target and Host authorities invalidate those views. Remote URL matching
is case-sensitive; established local path matching remains case-insensitive.
Invalid selecting patterns fail before policy publication. Snapshots preserve
predicate lifetime, and producer admission/sealing rechecks one grouped current
expression. Flat inherited IDs cover every owner, rather than claiming a union
of unrelated owners' authority. Raw shared originals carry no arbitrary singular
HTTP metadata; independent unknown payload retains transport metadata only.

Only the concrete HTTP packet processor enables/advertises HTTP selectors.
Constructor installation preserves cached HTTP policy validation without granting
generic or string-only capability claims. The older `http_path` catalog spelling
normalizes to `http_url`. Original bytes, lengths, time, link type, physical source,
transform provenance and attached RADIUS observations remain detached from caller
buffers. Unknown mutable ancillary data is rejected before retention. Queued TCP
contexts use owned provenance flags and intern charged routing identity, avoiding
borrowed ancillary arrays and repeated retained namespace strings.

Logical aggregate retention is configurable with `--http-buffer-bytes`; retained
packet count also uses `--buffer-size`. Session/worker and header limits use
`--http-max-sessions` and `--http-max-header-bytes`. Typed flags/environment/YAML
resolution and framing-reservation relationships are validated before pre-run
resources. Native copied bytes, metadata projections and selected proof leases
remain charged through their actual owner. These are logical raw/known-metadata
limits; lazy decoder allocations, Go allocator overhead, stacks and physical RSS
are not claimed as measured or fully reserved memory.

Capture finalization joins HTTP framing before the producer's final seal, while
`FinishCapture` preserves queued proof leases until that seal. Final `Close`
discards remaining ownership afterward. Transport reconnect alone does not invoke
capture finalization. Shutdown without native EOF, worker refusal, quota failure,
conflicting retained overlap and directional malformed framing have explicit
terminal paths and release tests.

HTTP event mode remains explicitly unavailable: its existing pre-reconstruction
selection and dequeue/publication boundary still require complete event admission
and capture-generation integration. Negotiation-only event fallback is not used
to bypass pending event custody. HTTPS key delivery/decryption, aggregate protocol
parity and post-seal queue/recovery evidence remain governed by their open tasks.

Verification includes actual retained native tests for split/coalesced originals,
all-owner rejection, server-first nondefault ports, captured HEAD/informational
responses, malformed chunks/trailers, opaque tunnels, independent selection,
policy/local lifetime changes, retained overlap, source/file/mirror boundaries,
pre-allocation quotas, queued ancillary detachment and exact terminal release.
Body keyword tests cover decoded text across chunks/segments, explicit opt-in,
preview bounds and rejection of coalesced next-message borrowing. Real Hunter
provider/producer integration verifies original packets and complete inherited
IDs through final producer sealing. Focused store/processor race suites pass
three repetitions; complete affected race suites also pass. Manual checks pass
all 47 tooling tests and all three editions; Catalan and German each translate
all 6140 current messages.

Final integration checks pass: `make GOFLAGS=-p=2 test build-matrix verify-no-li`,
complete affected HTTP/hunter/capture/event-analysis/email/pipeline race suites,
final HTTP/hunter/filtering/forwarding/command race checks after context ownership
fixes, and `make manual-check manual`. The matrix covers supported non-CUDA role
and LI partitions and vetting; CUDA link builds require their configured builder.
The rendered HTTP help and flag contract were reviewed and updated for the new
resource settings and explicit packet-only mode.

### Event capture activation and signed publication boundary

Capture publishes its own physical epoch only after every source has completed
setup and filter attachment, before opening the shared packet/observer gate.
Failed activation publishes no packets. Hunter capture replacement clears the old
epoch before setup; successful reopens mint a new epoch. Quiesce preserves the
old identity for old-runtime draining, and a transport-only replacement retains
the active physical identity.

Event analysis validates that identity after dequeue and under the publication
read lock, before calling any custom packet processor, matcher or runtime.
Unknown, stale, foreign-node or contradictory stamped epochs are rejected.
Capture authority remains a separate current lease check: possessing an epoch
never grants capture permission. Rejected originals count as dropped packets,
without fabricating kernel or event-analysis loss.

Subscribed signed capture snapshots now enter the same event-session boundary as
ordinary semantic policy changes. Old runtime EOF events and the closed dispatcher
must acquire and finish old-session custody before the replacement matcher and
producer become available. Existing historical event identities are retained.

Regressions hold an already-dequeued packet behind the publication writer while
its real source is reopened, verify all-source prequeue publication and failed
replacement, and exercise an actual signed policy subscription with pending
EOF-generated connection custody and explicit ACK. Transport integration fixtures
now supply physical capture identity before queue insertion; failover explicitly
asserts that the identity survives destination replacement.

This is prerequisite progress on capture/policy integration. The broad common
message-pipeline tasks remain unchecked. Completed-message HTTP event selection,
configured event framing ports and completion-time authority still need wiring
before HTTP event mode can be enabled.

Verification passes: `make GOFLAGS=-p=2 test build-matrix verify-no-li`, the
complete affected capture/hunter/filtering/connection/event-forwarding and
event-analysis race suites, and focused actual DNS/SMTP/SSH/failover/signed
subscription regressions under the race detector. The supported non-CUDA role
and LI matrix includes vetting; CUDA remains assigned to a configured builder.
Independent read-only review found no new lifecycle or lock-ordering defect.

### Completed HTTP event admission and concrete registration

The event runtime now accepts an explicit, cloned HTTP framing/selection profile.
Configured ports establish framing and endpoint roles before a tiny first
fragment can be mistaken for SSH, SMTP or TLS. Complete captured request authority
continues to govern responses, informational replies, HEAD framing and opaque
transitions even when a request itself is not selected. Ordinary selection
rejection consumes the complete message and does not stop later framing.

The completed-message callback receives typed HTTP metadata, captured transport
addresses and an explicitly enabled bounded body preview. HTTP and associated
file observations share the same gate; rejected HTTP cannot initiate file
analysis. Accepted file analysis retains the full bounded message content rather
than hashing a truncated keyword preview. Connection and inventory accounting
retain their independent runtime behavior. Transported metadata without trusted
completed-framer evidence cannot bypass an installed selector. EOF completion
also checks current selection authority.

An internal hunter HTTP event profile installs the concrete selector before
cached policy validation, observes capture-eligible fragments before field
selection, and combines local predicates with current remote IP/host/URL
alternatives under one matcher snapshot. It uses the capture-epoch/publication
boundary above; physical identity never substitutes for current capture
permission. Local arrays and framing bounds are owned snapshots. Invalid explicit
status selectors are rejected instead of silently dropping the positive group.
Packet fallback, an additional packet processor and incompatible VoIP/raw
profiles are refused. Configured session admission uses the existing actual
bidirectional connection bound.

HTTP framing ports, local predicates, body/header/session settings, empty-policy
behavior and capture BPF now bind this profile's retained event-session identity.
Changed settings cannot rewrite or reuse pending historical records; once those
records drain, changed semantics receive a new session. Generic session
fingerprints remain compatible.

Real transport qualification exposed and fixed a capability-publication gap:
connection registration was intersecting a validated concrete HTTP catalog with
the generic matcher a second time, stripping host/URL selectors. Shared catalog
projection now preserves them only for an explicitly installed concrete HTTP
path, including retained raw HTTP. String-only claims remain unavailable;
`http_path` still normalizes to `http_url`, and explicit empty catalogs remain
empty across registration and reconnect.

The command still rejects HTTP event mode. Its `--http-buffer-bytes` scope includes
aggregate retained framing/metadata, while the event runtime currently has a
per-connection application/control envelope and separate page thresholds. Those
thresholds are not strict preallocation reservations. Aggregate byte accounting
must cover retained buffer capacity, marks/ranges, source metadata, control state,
queued pages and synchronous header/body projections before the command can map
its existing resource settings into event mode. No aggregate memory or RSS claim
is made by the internal profile, and broad common-pipeline tasks stay unchecked.

Qualification covers one-byte/server-first framing on nondefault and otherwise
conflicting protocol ports, bounded headers, complete coalesced selection,
request-dependent HEAD/informational replies, chunked/body-preview boundaries,
file suppression, metadata-only refusal, completion-time authority and EOF.
Actual hunter/processor TLS transport reconstructs a split request on port 18080
under a remote host selector and local method predicate, rejects independent
coalesced nonmatches, preserves event identity and sends no raw substitutes.
Recovery tests cover unchanged and changed local methods, ports, preview/session
bounds, empty policy and capture restrictions, with pending and drained custody.

Verification passes: `make GOFLAGS=-p=2 test build-matrix verify-no-li`, complete
affected event-analysis/filtering/hunter/connection/event-forwarding/HTTP race
suites, and a second complete normal suite after the final configured-port output
gate. Final whole event-analysis and focused HTTP hunter race suites also pass
three repetitions after that gate. The supported non-CUDA role/LI matrix includes
vetting and implementation exclusion; CUDA qualification remains assigned to its
configured builder. Independent review covered selection, recovery, policy
publication, locking, fallback refusal and explicit-port behavior.

### Aggregate HTTP event retention and command activation

HTTP event framing now shares a producer-runtime byte ledger across capture
sources, interfaces and native connections. Admission reserves derived parser
workspace, active native/capture/application descriptors and source namespace
ownership before a new connection can allocate framing state. The workspace
covers bounded control state, directional retained headers, active parser
scratch, chunk/body/protobuf copies and synchronous event projections. Its size
comes from the actual bounded representations rather than an empirical RSS
estimate or a performance target.

Application storage growth reserves both old and replacement capacities before
copying. Capture marks and sequence ranges have explicitly reserved capacities;
mark slots include detached source/provenance ownership. Consumed slots clear
references while reusable storage remains charged. Source/context encoding and
coalesced scatter/gather scratch also preflight their temporary ownership. The
budgeted profile admits only configured HTTP ports into application framing, so
unrelated protocol state cannot bypass this ledger. Connection and inventory
trackers retain their independent bounds and observations.

Native reassembly now has optional active-page reservation hooks. Queued input
and `KeepFrom` retention reserve the entire required page set before page checkout
or copying. Pages retain the original accounting owner and context through
release, including cross-assembler ownership. Multi-contribution preflight rolls
back earlier reservations on refusal before relinking. Refusal fences the native
generation and cleans both directions without manufacturing a missing sequence
gap. Cache returns and reusable assembly scratch clear borrowed references;
empty allocator slabs remain outside active logical accounting.

Workspace/session refusal preserves already admitted connections and requires a
fresh client SYN for subsequent new admission instead of treating later HTTP
headers as a new passive generation. A failed context reservation before exact
flow lookup conservatively stops potentially affected existing HTTP owners and
uses the same fresh-connection boundary. Per-generation buffer/page failures
remain terminal for that generation. EOF, close, reset, expiry and overlap abort
release their owners exactly once; the fixed workspace remains owned through
synchronous EOF emission and native retirement. Usage, peak, limit and refusal
categories are available as runtime retention statistics. Hunter analysis-loss
metrics count refused reservations without inventing packet/kernel loss or
missing-event sequence coverage.

The HTTP command now supports `--forward-mode events` with its existing typed
ports, local selectors, preview/header/session settings and
`--http-buffer-bytes`. Impossible byte limits and event framing/preview settings
fail before debug, capture or store initialization. The existing combined event
framing envelope remains 1 MiB per connection. Packet fallback is explicitly
rejected for this HTTP event profile. Raw packet mode retains its native retained
original/owner graph and separate framing configuration. Aggregate byte settings
also bind the event-session fingerprint, so resizing cannot reinterpret pending
historical custody.

The HTTP byte scope covers active logical framing/provenance and parser
workspace, not heap/RSS, allocator bucket/cache overhead, independent
connection/inventory state, selector-owned work, event queues, accepted file
analysis or transport custody. Those components retain their separate bounds.
A conservative parser reservation can refuse another connection before the
configured maximum session count is reached. This increment completes command
activation for the bounded HTTP event path; broad cross-protocol resource and
message-pipeline tasks remain unchecked.

Regressions cover aggregate source pressure, exact-limit and overflow refusal,
high-fragment metadata growth, native queued-page denial, detached provenance,
consumed-slot cleanup, zero retained ownership after all terminal paths, existing
owner survival after new-workspace refusal, passive-header refusal after quota
recovery, and fresh-SYN admission. Actual hunter/processor TLS transport now uses
the bounded profile. Early command projection and a real rejected-startup smoke
check verify that an impossible byte limit creates no event spool. The reviewed
HTTP help snapshot and operator README describe the new mode. English manual
content and Catalan/German catalogs are updated together; all 6144 current
messages in each translation are complete, and all three editions build.

The aggregate field is omitted from a zero-bound legacy internal profile's
fingerprint encoding, preserving its pre-ledger binding. A fixed pre-ledger JSON
fixture verifies this compatibility, while positive aggregate-bound changes still
reject pending-policy reuse and rotate drained sessions.

Final checks pass: `make GOFLAGS=-p=2 test build-matrix verify-no-li`, complete
affected native/capture/event-analysis/HTTP/hunter/connection/command/email race
suites (with the reviewed help snapshot updated), repeated final HTTP hunter
race checks, and focused final configuration/recovery compatibility race checks.
`make manual-check manual` passes all 47 tooling tests and builds all three
editions with complete current Catalan/German translations. Rendered HTTP help
and rejected-startup behavior were inspected. The supported non-CUDA role/LI
matrix includes vetting and implementation exclusion; CUDA remains assigned to
its configured builder. Independent reviews found no further active-ownership,
release-order, overflow or locking defects.

### SMTP event preview parity

The reconstructed SMTP event path now uses the same bounded UTF-8 preview
append operation as native SMTP. Invalid byte runs and multibyte cutoffs cannot
produce an invalid transport string or exceed the configured byte limit. Line
separation follows observed wire lines, preserving leading empty lines even when
the retained preview is initially empty. Explicit body opt-in, observed size
accounting and per-transaction reset remain independent of retained text.

Focused normal and race tests (three repetitions) pass across email, event
analysis and hunter command packages. New reconstruction cases exercise opt-out,
exact and truncated limits, invalid UTF-8, complete code-point boundaries, leading
empty lines, protobuf serialization and the next transaction after truncation.
Existing native preview and diagnostic privacy checks also pass. This parser
correction does not complete SMTP hunter event selection or the broader mail
checklist item; no additional checkbox is marked complete.

### DNS and TLS command configuration projection

DNS ports, UDP-only capture and the legacy tunneling switch now resolve strict
native settings using explicit flags, canonical environment, selected YAML and
defaults. TLS capture ports use the same priority. Port lists reject empty
components, nondecimal text, zero, out-of-range values and duplicate numeric
ports. Malformed selected native types and container shapes fail before the
optional debug listener starts; a valid higher-priority value can override an
invalid lower-priority leaf. Errors do not echo configured port text.

DNS ports feed both the BPF candidate and the owned canonical DNS event policy.
Explicit canonical DNS-notice settings preserve precedence over the legacy
switch. The DNS command no longer publishes a global Viper override, and raw DNS
analyzer startup consumes the resolved runtime policy. TLS ports feed capture
BPF and configuration diagnostics. The command README documents the exact
supported environment names and precedence.

Focused normal and repeated race configuration suites pass. Full hunter command
tests pass with both `all` and `hunter` build tags. Full email, event-analysis and
hunter package tests pass with `all`; the initial command-package run exposed a
nil-policy test fixture during development, corrected before the successful
final command runs. Existing SMTP preview tests remain green.

This increment does not complete the broad configuration or protocol checklist
rows. DNS still needs completed-message domain selection before packet filtering,
a scoped bounded query tracker and integrated resource accounting. TLS still
needs configured event ports, completed-hello selection and retained-original
ownership for shared record headers. Packet-local positive field filters can
still reject split DNS/TLS input before reconstruction. No new checkbox is marked
complete on the strength of command projection tests alone.

### Completed DNS event selection

The DNS hunter now installs a dedicated completed-message profile in event mode.
Capture-eligible TCP fragments reach canonical reconstruction before DNS domain
predicates run. Configured ports take precedence over competing protocol hints,
and form an event allowlist; UDP-only also refuses TCP reconstruction. A private
completion proof accompanies validated UDP messages and length-delimited TCP
messages. Transported or guessed metadata cannot supply that proof.

Selection evaluates every question name, answer owner and CNAME target, retaining
the existing first-question event projection. Current applicable DNS and IP
predicates are alternatives; unrelated active selectors cannot become empty-policy
allow. DNS output and its tunneling notices share the completed selection gate.
Other application metadata and competing DHCP/NTP/RADIUS output cannot bypass a
dedicated DNS profile. Connection and inventory observations remain independent;
DNS inventory uses configured ports and validates wire structure before decoding.

The typed profile owns its ports and binds ports, UDP-only, session settings,
empty-policy behavior and capture BPF into event recovery identity. An explicit
analysis policy must agree with the profile's DNS ports. Packet fallback and
incompatible HTTP/VoIP/custom processor paths are rejected. The existing physical
capture epoch, capture lease and serialized policy-publication boundary apply to
the new path. Unfinished old reconstruction is discarded when policy changes;
historical accepted spool records retain their original custody. Zero session
count inherits the established runtime connection bound, without introducing a
new performance gate.

Before dedicated-profile decoding, an allocation-free structural preflight checks
all declared sections, complete consumption, name expansion and compression-depth
bounds, backward compression references, known RDATA lengths and name-bearing
fields. Unknown RDATA remains opaque. This is structural framing validation, not
exhaustive semantic enforcement for every DNS RR extension. The existing shared
raw metadata projection remains in use to preserve canonical answer formatting;
validated decoded layers separately supply the full selecting name view.

Qualification includes actual hunter capture identity and authenticated event
transport with split TCP length prefixes, a second-question match, a rejected
coalesced message and a selected barrier. Runtime tests cover configured ports
that conflict with SSH/SMTP/HTTP/TLS conventions, UDP-only, all selecting names,
metadata-only and other-protocol output refusal, malformed wire, independent
connection/inventory output and notice gating. Hunter tests exercise capture
lease refusal, current applicable policy, profile ownership, constructor/capability
rejection, pending/drained spool recovery and unfinished reconstruction across an
actual policy/session replacement. The manual documents the behavior in English,
Catalan and German.

The broader DNS tasks remain open: raw packet selection is still packet-local,
query/response tracking still needs a scoped bounded canonical owner, and DNS
analysis still lacks producer-wide aggregate retention accounting. The dedicated
path inherits existing incomplete-buffer, connection and native-page behavior;
those are not evidence of a new aggregate byte quota. No broad common protocol,
identity or resource checkbox is checked off by this increment.

Validation for completed DNS event selection:
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including integration,
LI suites, supported non-CUDA binary/package partitions, vetting and non-LI
exclusion. Complete affected event-analysis, hunter and command race suites pass;
final focused canonical/guard/recovery/transport cases pass three repetitions.
Hunter-only command and DNS integration tests also pass. The final command port
parser checks its representable entry count before allocating port descriptors.
`make manual-check manual` passes with all current messages translated and all
three editions built; the new DNS content is present in each rendered edition.
No dependency or wire format changes are introduced. CUDA hardware/link, live NIC
and native Windows execution are not claimed.

### Shared bounded DNS query correlation

A shared DNS correlator now owns query/response association for the dedicated
DNS event profile and the legacy query-tracker adapters. Keys include complete
normalized capture scope, transport, client/server addresses and ports,
transaction ID and a nonzero native TCP generation where applicable. Association
also requires the opcode and ordered complete question identity. Shared wire
validation and question hashing preserve compression/case equivalence, exact
label boundaries, type/class and arbitrary label bytes without sanitized-string
collisions. All questions participate; first-question metadata is insufficient.

Queries are observed before output filtering and never grant selection. Repeated
or reused keys become ambiguity tombstones; successful queries leave consumed
tombstones so late duplicate responses cannot immediately attach to reuse.
Count and logical byte bounds include both pending entries and tombstones, with
no eviction of admitted owners to make room. Refused admission starts a bounded
quarantine for new ownership while independent admitted queries remain usable.
Defaults are 10000 entries, 16 MiB logical metadata and a 30-second capture-age
horizon. These are bounded tracking defaults, not performance acceptance gates.
Map buckets, allocator caches, TCP pages/framing, decoder projections and other
analysis owners are outside this query-metadata budget.

Missing capture timestamps cannot supply RTT or silently hide ID reuse. Valid
unclocked messages taint an existing key or defer new ownership until a known
capture observation establishes its age horizon. Timer advances cannot expire
unanchored taints. Canonical DNS maintains a trusted capture high-water clock
separate from event-envelope wall-clock fallback; live idle expiry maps elapsed
local time onto that clock. Every contributing TCP capture mark preserves time
availability, including equal fallback timestamps that would otherwise coalesce.

The native event stream mints unique connection generations, shares them across
both directions, and retires their queries on integrity loss or completion.
EOF/reset/close clear applicable tracking, and policy replacement retains its
existing analysis/session fence. The DNS event profile installs explicit bounded
policy defaults, and its analysis fingerprint binds the query limits. Generic
nil-correlation policies preserve their previous fingerprint. Earlier-profile
pending records still require their original profile to drain; they are not
rewritten or retired to adopt new analysis semantics.

The legacy QueryTracker delegates to this same core and no longer starts an
immortal cleanup goroutine. CLI capture passes stop the tracker on cleanup;
live passes own a joined ticker using capture time plus local elapsed time, and
replay never uses that ticker. The standalone processor exposes owner-driven
advance and stops tracking on shutdown. Scope adapters preserve supplied capture
and file facts and reject conflicting stamps. Internal constructors return errors
for invalid tracker configuration. Legacy display/packet entrypoints require
original wire proof and a known scope; packet-local TCP without an actual native
generation remains unassociated rather than inventing connection ownership.

Qualification covers port/scope/epoch isolation, exact multi-question identity,
ambiguous reuse, capacity/byte refusal, tombstones, monotonic and inclusive expiry,
unknown timestamps, live idle mapping, EOF/reset/stop, native generation reuse and
positive-gap retirement. Actual hunter capture and authenticated event transport
preserve a capture-derived 25 ms RTT from a split TCP response. Borrowed protobuf
inputs remain unchanged, and fallback timestamps a day ahead cannot expire an
independent known query. Pending/drained recovery checks include changed query
limits. The operator documentation is updated in English, Catalan and German.

The broad DNS consolidation row stays open: legacy packet consumers still need
to share the native framed-TCP orchestration rather than supply only packet-local
proof. Raw stream selection and producer-wide DNS decoder/reassembly accounting
also remain incomplete. This increment does not establish those requirements.

Validation for shared bounded DNS query correlation:
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including integration,
LI suites, supported non-CUDA binary/package partitions, vetting and non-LI
exclusion. Complete final DNS, event-analysis, policy, hunter and command race
suites pass after the unclocked-observation and trusted-clock guards. Focused
core, wire, ownership, timestamp and legacy lifecycle cases pass three race
repetitions; CLI and hunter-only package checks also pass. Actual transport RTT
checks pass three repetitions. `make manual-check manual` passes with 6148/6148
current messages translated in Catalan and German and every edition built; the
new correlation text is verified in each rendered edition. No dependencies or
wire schemas change. CUDA hardware/link, live NIC and native Windows execution
are not claimed.

### Aggregate DNS event retention and decoded projection

The dedicated DNS event profile now shares the qualified HTTP framing ledger
through protocol-neutral reservation helpers. Its positive aggregate byte limit
covers active native connection descriptors, owned source/context text, framing
buffer capacities, mark/range arrays, queued native pages and their contexts,
and complete-message decoder/projection workspace across capture sources.
Replacement buffers retain both old and new charges until ownership transfers;
terminal paths release native and dynamic ownership independently. The HTTP
statistics API remains compatible while DNS exposes its own ledger snapshot.

An allocation-free full-wire preflight derives the DNS decode reservation before
gopacket builds section/name vectors. The charge includes decoded sections,
sanitized typed/protobuf fields, selecting names and canonical event projection
workspace, and remains held through selection/publication. Inventory decoding
uses the same reservation before its separate decode. Dedicated raw capture
decodes only through transport before reservation, including standard DNS ports;
it discards supplied application trees without cloning them. Already decoded
local packet objects remain caller custody. Query correlation, connection
inventory, selector-owned work, dispatcher/event custody, allocator rounding and
idle caches retain independent accounting; this logical storage limit is not a
process RSS or performance acceptance gate.

Native session, source and workspace admission refusal fences new TCP ownership
until a fresh SYN. Where failed metadata admission cannot safely identify the
affected owner, framing continuity is conservatively fenced. A refused complete
DNS projection still taints possible query-ID reuse without manufacturing RTT.
Reservation refusals count analysis-loss attempts, including separate inventory
and publication attempts, rather than invented packet, kernel or event-sequence
loss. EOF/reset/close and integrity retirement recover the corresponding charges.

`hunt dns` exposes positive `--dns-buffer-bytes` (67108864 bytes, 64 MiB) and
`--dns-max-sessions` (100000). Strict CLI, canonical environment, selected YAML
and default precedence applies before debug/store/capture startup. Explicit
resource controls require event mode. The controls map to the owned runtime
profile and its recovery fingerprint; zero remains only the legacy internal
programmatic byte profile, not a command-line unlimited override.

Canonical DNS now projects one strictly validated decode instead of reparsing
wire offsets through tolerant recovery. Multi-question answer offsets, distinct
NS/PTR/CNAME targets and AD/CD flags are preserved, with owned UTF-8 text. These
semantic corrections advance the global analysis revision to
`network-observations-v6`, changing every event-profile fingerprint. Earlier or
unversioned pending custody is preserved and refused under current semantics;
it must drain using its original version/profile. Drained incompatible sessions
rotate producer identity rather than reusing historical IDs. The old empty
fingerprint exception is removed because unknown semantics cannot authorize
current analysis. No wire/storage schemas or dependencies change.

Qualification covers cross-source aggregate pressure, reservation lifetime
through selection, native page/context charges, each refusal category, fresh-SYN
recovery, coalesced messages, EOF/reset/close/idle/integrity cleanup, decoder
refusal ambiguity and actual hunter analysis-loss units. Projection fixtures
exercise multiple questions and named record kinds; pending/drained recovery
fixtures cover byte-bound changes, the preceding revision and unversioned
policies without modifying retained data. Raw standard-port fixtures qualify
transport-only decoding and refusal before application expansion, and supplied
application trees do not change dedicated runtime allocation counts. The
operator documentation and both translation catalogs describe the limits and
migration behavior.

Broad shared-resource and DNS consolidation rows remain open: raw DNS selection
is still packet-local, and legacy packet consumers do not yet share native
framed-TCP orchestration. No broad checklist item is marked complete by this
increment.

Validation for aggregate DNS event retention:
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including integration,
LI suites, supported non-CUDA binaries/package partitions, vetting and non-LI
exclusion. Complete affected DNS, event-analysis, policy, hunter and command
race suites pass. After the final local-entry fixes, complete event-analysis,
hunter and command race suites pass again; focused lazy/raw preflight,
truncation, correlation, retention and recovery cases pass three repetitions.
`make manual-check manual` passes with 6153/6153 current messages translated in
Catalan and German and all three editions built; rendered DNS text is verified
in each edition. No dependencies change. CUDA hardware/link, live NIC and native
Windows execution are not claimed.

### Stage-loss consumers and source-report availability

The five existing capture, analysis, queue, unsupported-kind and transport loss
counters now survive hunter/list/topology JSON conversion and remote domain/TUI
conversion. Distributed Statistics displays each hunter's counters separately
with its processor owner. Counts retain their existing stage-reported units;
analysis can represent refused or failed analysis opportunities, and stages can
overlap. They are not summed into packet loss, percentages or node health. TUI
detail-feed sampling and its queue losses remain separate diagnostics.

An additive optional `ConnectedHunter.source_stats_reported` status field closes
the gap between source reporting and processor-created default statistics.
Registration/re-registration starts false; a stats-bearing heartbeat makes it
true, including an empty zero-valued report. Nil-stat heartbeats retain the last
report and availability. Local tap snapshots report their actual local source
statistics. Processor-owned policy/admission fields stay accessible in the
existing stats object before a source report. Missing stats objects remain
unavailable; explicit false suppresses synthetic stage zeros; legacy absence
preserves the numeric snapshot with source availability labeled unknown.

Manager status enumeration copies counters and availability under the same read
lock and detaches nested status data. Identity-bearing stream admission retains
its existing pointer contract. JSON/domain/TUI adapters preserve optional-field
presence and own the boolean used by deferred snapshots. Status and topology
queries, registration notifications and local tap status carry the field;
downstream propagation retains its additive protobuf semantics. This is report
availability, not freshness, capture-generation fencing or a new health policy.
Older readers ignore the field; older processors leave source availability
unknown. Event/raw custody formats and analysis fingerprints are unchanged.

Qualification includes actual processor registration, acknowledged heartbeat,
status RPC and JSON output with distinct stage counts while packet drops remain
zero. Availability cases cover initial registration, nil and empty reports,
nonzero snapshots, nil-report preservation, re-registration and topology parity.
Consumer fixtures distinguish missing objects, explicit false, true zero and
legacy unknown, preserve full unsigned counts and prevent borrowed-pointer
changes from altering deferred display. Concurrent manager snapshots qualify
the source flag and stage counters together. Operator documentation and Catalan
and German translations describe the status field and display semantics.

The broad telemetry rows remain open: counter placement/lifetime, complete units,
saturation, pressure warnings, reliable delivery diagnostics and fault-aware
health still require their own implementation and end-to-end qualification.

Validation for stage-loss consumers and source-report availability:
complete affected processor, status-client, remote-capture and TUI race suites
pass. Focused report-lifecycle, snapshot, wire-presence and actual RPC cases pass
three race repetitions, including local tap status and registration notifications.
`make manual-check manual` passes with 6155/6155 current messages translated in
Catalan and German and all three editions built; rendered CLI and remote-monitor
content is verified in every edition. The management message is generated with
the repository's existing Go plugin version 1.36.12 and installed protoc 7.36.1,
which supports the additive optional field; generation records those actual
versions. No RPC/service regeneration, dependencies or custody formats change.
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including integration,
LI suites, supported non-CUDA binaries/package partitions, vetting and non-LI
exclusion. CUDA hardware/link, live NIC and native Windows execution are not
claimed.

### Terminal hunter causes and fault precedence

The hunter now latches its first terminal setup, producer or storage error before
cancellation. Synchronous setup errors are recorded before deferred cleanup can
fail; raw batch encoding/uncommitted retention failures, exhausted event
recovery, producer rotation, failed event-policy boundaries and owned-store
cleanup retain their actual causes. `Start` observes that same cause only after
workers, capture ownership and resource cleanup have joined. Repeated failures
cannot replace it, and lifecycle admission/close ownership remains unchanged.

Committed retention-policy losses stay nonfatal. A caller's normal cancellation
does not become a policy-boundary fault when all underlying causes are only
cancellation/deadline errors; a joined storage error or explicit terminal sink
error remains fatal. The health provider reads only the latched error. It never
renews a lease, advances a clock, consumes custody or invokes capture admission.
When a heartbeat is sent, the existing ERROR enum takes precedence over stopping,
buffer/drop warnings and healthy peer acknowledgements. Existing warning
thresholds and the production heartbeat interval are unchanged.

The event dispatcher optionally notifies its owner once on the first terminal
sink failure, after admission is fenced and before potentially blocking logging.
It continues routing already accepted events to the established failed-event
custody path. Direct `Producer` identity exhaustion now exposes a typed cause:
the final valid identity remains usable, and a subsequent failed assignment
notifies the owner without wrapping or inventing an event sequence. Every
dispatcher assignment entrypoint participates, including side-effect identity
assignment and lossless admission. Lossless admission also honors the terminal
fence while retaining accepted work. Callbacks run outside admission locks and
must return promptly without invoking blocking dispatcher shutdown.

Qualification includes a real raw spool and stalled capture-cleanup barrier,
preservation of the first error over later failures, normal cancellation,
committed drop-new policy, final-batch residual loss recovery, failed rotation,
actual event sink failure and a resumed near-limit producer pipeline. Dispatcher
fixtures exercise each assignment entrypoint, callback ordering/uniqueness,
ordinary sink errors, malformed/unsupported input, final valid event draining,
and accepted lossless failure custody. A real gRPC peer acknowledges heartbeat
messages while fault health remains ERROR; deterministic test ticks do not alter
the production timer. Concurrent cause polling and cancellation classification
are exercised under the race detector.

Raw and event policy-quiesce/drain failures use the same cancellation-aware
classification, including expiry cleanup that returns a storage error alongside
caller cancellation. Fatal paths latch before their own error logging. An
isolated blocked-logger regression observes the original storage fault and
cancellation while logging is still blocked; a real reliable boundary deadline
on a live parent context remains terminal, and `Start` still waits for the
stalled capture-cleanup owner to finish.

The encompassing health/lifecycle rows stay open. Capture still lacks a complete
post-readiness terminal result/cause contract. Cancelling the run can close the
heartbeat stream before a final ERROR reaches the processor; this increment
does not guarantee remote final-cause delivery or establish transport-generation
freshness. Multi-source `ProducerSet` exhaustion notification is unchanged.
Existing dispatcher assignment refusals remain count-only admission drops and
can contribute to the inherited queue-loss statistic; this increment does not
redefine those units or create exact loss ranges for unassigned attempts. No
wire/storage formats, event analysis revision, dependencies or product settings
change. The hunter and operations manuals describe behavior and limitations in
English, Catalan and German.

Validation for terminal hunter causes:
`make GOFLAGS=-p=2 test build-matrix verify-no-li` passes, including integration,
LI suites, supported non-CUDA binaries/package partitions, vetting and non-LI
exclusion. Complete affected hunter/event race suites pass; after the final
policy-quiesce and logging-order fixes, complete hunter/event and hunter-command
normal and race suites pass again. Focused dispatcher terminal/exhaustion cases
pass five race repetitions; connection precedence/acknowledgement cases pass
three, and final actual owner/callback/logging regressions pass under race.
`make manual-check manual` passes with 6159/6159 current messages translated in
Catalan and German and all three editions built; rendered hunt/operations text
is verified in each edition. CUDA hardware/link, live NIC and native Windows
execution are not claimed.

### Checked capture runtime faults and generation ownership

Shared libpcap capture now reads synchronously through `NextPacket`, rather than
using the packet-channel helper that hid backend errors and could retry permanent
failures indefinitely. Only classified timeout/transient reads retry. Each source
classifies EOF independently: offline EOF is normal completion, live EOF is a
terminal read failure, and cancellation-induced closure is benign. Typed runtime
errors preserve the backend cause through unwrapping while displaying only source
and operation text. Readiness succeeds before readers can report runtime faults;
startup still reports exactly one readiness result.

`InitWithBufferReadyChecked` returns the first fault after readers, statistics
workers, handle cleanup and cancellation watchers join. Its optional callback
reports that fault before logging, generation cancellation or cleanup; callbacks
must return promptly without reentering lifecycle methods. Legacy void wrappers
remain available. An early packet consumer completion now cancels and joins the
reader owners before the checked return. Established consumer drain deadlines
remain unchanged; reader joining does not claim an unbounded consumer drain.

Hunter capture snapshots context, buffer, completion channel and fault callback
per generation. A separate owner token fences retired notifications independently
of physical capture provenance, and overlapping starts cannot orphan an active
owner. Fault callbacks avoid the lifecycle lock and finish before generation
completion. The hunter feeds these faults into its existing first-cause latch,
so cancellation and later cleanup errors cannot replace the original read cause.
Tap preserves checked startup/runtime causes through local source cleanup and
processor shutdown, including a genuine cleanup error alongside cancellation.
True offline EOF is benign; a local source keeps its owning run alive for
buffered processing and explicit stop, without claiming a new replay-drain
completion contract. Generic live `sniff` returns checked
capture errors; protocol-specific legacy void wrappers continue logging them.
Watch diagnostics now describe both setup and runtime capture failures.

Regression coverage includes real truncated PCAP records after successful
readiness, clean offline EOF, unexpected live EOF, transient retry, cancellation,
mixed sources, callback uniqueness, source/operation redaction, blocked attachment
cleanup, original-cause preservation, owner joins, stale notifications, handler
snapshots, overlapping-start rejection, unscoped capture, deliberate restarts,
and actual hunter/processor startup and shutdown. Existing generated-PCAP
fixtures explicitly model finite offline input or keep live streams open through
intentional cancellation rather than relying on silent live EOF.

Broader lifecycle, health, capture and offline-integration rows remain open.
Shutdown still does not guarantee delivery of a final ERROR heartbeat or terminal
cause to a processor, nor establish remote freshness or transport-generation
identity. No wire/storage format, analysis revision, dependency or product default
changes. Hunter/operations documentation is updated in English, Catalan and German.


Validation for checked capture runtime faults:
`make GOFLAGS=-p=2 test` passes, including the complete all-tag and LI suites;
`make GOFLAGS=-p=2 build-matrix verify-no-li` passes supported non-CUDA binaries,
package partitions, vetting and non-LI exclusion. Final affected normal suites
and complete hunter/capture, processor/source, sniff/watch and TUI race suites
pass; focused ownership and original-cause cases also pass repeated race runs.
The complete capture suite is repeated under race after the final mixed-cause
cancellation classification correction. `make manual-check manual` passes with
6160/6160 current messages translated in Catalan and German, all three editions
built, and hunt/operations rendered paragraphs checked in each language. CUDA
hardware/link, privileged live NIC and native Windows execution are not claimed.

### Original capture accounting and connection-owned terminal failures

The shared activated reader reports each successful, nonnil backend record before
cancellation can discard its delivery, before normalization/reconstruction and
before queue admission. Failed/transient/empty reads and pre-activation socket
drains are excluded. The callback carries no borrowed packet data, must be fast
and concurrent-safe, and is snapshotted for each capture generation. Hunter
installs its run-owned cumulative collector before source startup; tap uses its
stable local-source atomic statistics. Both preserve totals across buffer and
transport replacement. Neither persistence across a process restart nor counter
saturation is newly claimed.

Counting is removed from hunter packet/event dequeue and all local-source dequeue
branches, including synthetic SIP injection. Fragment originals count separately;
a reconstructed packet, derived view, selected event, replayed transport batch or
later email handoff adds no source capture. Ordinary finite PCAP inputs passing
through this activated reader follow the same observation rule. Separate indexed
or sorted replay rereads are unchanged. Capture's existing processed-output and
native libpcap received/drop diagnostics remain distinct.

Existing heartbeat and packet-batch fields publish the same cumulative source
snapshot. Processor status preserves it, and tap batch statistics feed the virtual
hunter projection used by management JSON and TUI. Processor received-product
counts remain independent, rather than reconstructing source originals from
received traffic. Original source counts now include queue refusals and fragments
that never become an output, even while no processor/consumer is ready. Existing
legacy loss counters can overlap; percentage definitions, unique final loss,
metric epochs/saturation, charged-byte gauges and availability remain open tasks.

Connection management now reports its own terminal configuration errors to the
hunter before cancellation, logging or cleanup. Explicitly bounded connection
managers likewise preserve the cause that exhausted their attempt cap; ordinary
Hunter configuration retains unlimited transport retries. Packet/event startup
and shared-policy wait paths stop with that first cause rather than leaving
capture alive or discarding accepted-mode errors. Reader/store ownership remains
joined before the run returns, including stalled capture cleanup.

Individual authentication, TLS, profile or policy candidate failures remain
retryable under existing failover semantics. All attempt setup, pending-policy
and event-ingress commit failures publish a reason before cleanup and preserve
it through cooldown. Lazy gRPC client creation stays connecting; successful
registration begins ingress/policy negotiation. Terminal selection survives
stopping/cooldown and takes health ERROR precedence. These compatible existing
selection fields do not guarantee a final remote heartbeat or terminal-cause
freshness. The encompassing health and shutdown outcome rows remain open.

Regression fixtures exercise actual IPv4/IPv6 fragment input, queue refusal before
consumer readiness, a successful read racing cancellation, callback snapshots,
real capture-generation replacement, synthetic SIP output, cumulative concurrent
collector publication and local batch totals. Actual hunter packet/event paths
count originals before any consumer can dequeue. Real loopback peers distinguish
stalled registration, failed candidate followed by success, attempt-cap exhaustion
and ingress-commit failure. Hunter startup tests cover ordinary packets/events,
shared-policy waits, original-cause retention and a blocked cleanup owner.
No wire/storage format, analysis revision, dependency or product default changes.

Validation for original capture accounting and connection-owned failures:
`make GOFLAGS=-p=2 test` passes the complete all-tag and LI suites. Final
`make GOFLAGS=-p=2 build-matrix verify-no-li` passes supported non-CUDA binary
builds, package partitions, vetting and non-LI exclusion. Complete shared-capture,
hunter/capture, forwarding/statistics, processor/source, hunter and hunter-command
race suites pass. Focused connection/terminal/order/count cases pass three race
repetitions; the affected authoritative-media integration cases pass three race
repetitions after replacing their obsolete capture-count processing checkpoint
with a test-only packet-processing barrier. Normal source EOF, capture-owner
joins, candidate failover and original packet authorization remain covered.
`make manual-check manual` passes with 6164/6164 current messages translated in
Catalan and German, all three editions built and rendered hunt/operations text
verified in each language. CUDA hardware/link, privileged live NIC and native
Windows execution are not claimed.


### Bounded detector startup and complete diagnostic consumers

All three existing detector limits now resolve as strict positive decimal entry
counts from canonical environment, selected YAML and established defaults. Null
objects/leaves, booleans, fractions, malformed decimal text, overflow and explicit
nonpositive values fail before bounded capture/debug/output activation. Hunt,
tap, process, sniff and watch use the same resolution; local sniff/watch initialize
the checked shared detector before use, while remote monitoring and indexed-file
preflight validate without creating unused shared state. Hunter/processor direct
constructors and `LocalSource.Start` reject invalid settings or shared-limit
mismatch before activating capture. An initial local-source validation failure
closes its batch channel and joins the processor consumer through normal owner
cleanup; duplicate active starts remain benign. Hunter saves its resolved snapshot and
passes it into application-filter construction rather than rereading later Viper
mutations. No new detector flags, defaults or process-memory acceptance target are
introduced.

Typed owned/default factories accept immutable `Limits`, validate before workers
or state allocation, and reject reuse of a differently configured shared detector.
The same supplied limits reach flow/cache construction and the explicit SIP
signature constructor. Legacy no-error bounded wrappers fail visibly on invalid
settings; explicitly unbounded low-level primitives remain outside these paths.
All owned detector factories start and join the existing signature-maintenance
worker. Its idle SIP cleanup removes entries that lazy lookups already considered
expired; the existing wall-clock rule is unchanged.

Owned indexed-file display classification now uses the established fixed defaults
for SIP as well as flows/cache, eliminating its unintended global SIP-cap read.
It shuts down its owned detector at the end of indexing. Record this display
profile correction as manifest `AnalysisVersion` 3 and compact `AnalyzerVersion`
2; data schemas and canonical event analysis revision remain unchanged. Datasets
are temporary with session-owned caches rather than a persistent cross-process
analysis reuse path. Replay-clock invariance remains open and is not inferred
from this constructor-isolation fix.

SIP-pair pressure episodes count full insertions requiring live capacity
reclamation, independently of cap-removal counts and TTL removals. Shared capture
heartbeats expose the native count. One read-only projection maps native
snapshots to management status for hunter and local tap; an uninitialized detector
is nil/unavailable, and polling does not initialize it. The optional new field
preserves older-source absence separately from a measured zero. Existing flow,
cache and SIP gauges, lifetime counts and latest-eviction snapshots retain their
units; none contributes to packet-loss or node-health arithmetic.

Processor heartbeat storage and API snapshots preserve presence and own the
received message. JSON and remote conversion preserve omitted/zero/nonzero SIP
pressure values. TUI handler messages, direct topology/tap adapters, deferred
statistics, contributions, node snapshots and connection-store accessors detach
optional detector messages, including their optional scalar. Per-hunter TUI
statistics show flows, cache and SIP-pair entries, capacity/TTL removals, pressure
episodes and latest batch size/duration separately. Missing source reports or
missing detector messages stay unavailable; a present legacy snapshot retains its
other values even when the new SIP pressure metric is absent. Latest-eviction
samples remain unavailable until a positive batch is recorded; a measured duration
of zero remains valid.

Qualification covers malformed/default/environment precedence, selected nulls
masked by defaults, immutable factories, cap enforcement, expiry-only versus live
pressure, owned idle cleanup/shutdown, direct constructor refusal before persistent
storage, and a saved hunter configuration surviving later global mutation. Fresh
subprocesses isolate shared-detector lifecycle tests. Actual protobuf round trips
preserve optional nil/zero/nonzero through heartbeat storage, detached API
snapshots and hunter/list JSON, while UI regressions verify ownership and display.
English performance/configuration guidance and Catalan/German editions document
positive limits, environment names, fixed indexed analysis and diagnostic units.
The broader shared-byte ownership, metric epoch/saturation, warning-rate and
replay-clock rows remain open. The management addition is optional; durable and
cryptographic payload formats and dependencies are unchanged. Generated management
code uses the repository's existing generator 1.36.12 and compiler 7.36.1.

Validation: `make GOFLAGS=-p=2 test build-matrix verify-no-li` passed, including
the all-tag suite, LI packages, supported build partitions, vet and non-LI
exclusion. Broad capture/hunter/processor/remote/TUI/type/command race suites
passed; detector race coverage passed with three repetitions. After the final
startup-cleanup and latest-sample display corrections, the complete source,
processor and TUI components suites passed again both normally and under the race
detector. `make manual-check manual` passed, including 47 tool tests, all three
editions and 6167/6167 current messages translated in each Catalan/German catalog;
the affected rendered performance/configuration pages were checked. No CUDA,
live-interface or native Windows qualification is claimed. Plan status after this
increment: 123 checked, 156 open.

### Portable fragment configuration and activation ownership

The common `ipv4_defrag` and `ipv6_defrag` resolvers use canonical prefixed
environment values before YAML and preserve omitted defaults. Counts require
positive decimal platform integers; idle and IPv4 sweep durations require positive
Go duration strings. Explicit zero, negative, null, boolean, fractional, collection,
empty and overflowing values fail without echoing authored values. Section shapes
and selected-file nulls masked by defaults are checked too. The IPv4 ingress no
longer treats authored null/zero as an implicit default. Native typed zero values
retain their established default meaning.

Checked capture resolves both families before backend activation and owns detached
options. Reusing a caller's options slice cannot turn earlier resolved globals into
apparent typed overrides or mutate that caller's state. Nonzero typed capture
configurations bypass their overridden family's unused globals; explicit context
setters, including zero-filled typed defaults, own ordered-reader precedence.
Each ordered pass freezes the IPv4 settings for its separate cursors and creates
one shared IPv6 pool with isolated correlation scopes. Existing datagram, fragment,
payload and per-datagram defaults and rejection behavior are unchanged. No eviction
mode, flags, wire fields, dependencies or storage schemas are introduced.

Hunt/tap/process/sniff/watch preflight checks both families before debug/output
activation. Watch-file validates without creating a detector, and direct sniff
handlers validate before protocol/output work. Direct hunter/processor constructors
refuse before persistent state activation. LocalSource validates after acquiring
its startup cleanup ownership but before buffer/backend activation; initial refusal
closes Batches and joins the processor consumer, including invalid settings applied
after processor construction. The legacy callback-based offline file-preparation
wrapper still opens files before invoking its supplied callback; checked reader
APIs validate before their own input opens, and actual command entry points validate
before invoking that wrapper. This does not claim a new callback configuration
contract.

Documentation records the IPv4 per-domain/per-cursor scope and IPv6 shared-pool
scope, precise retention units, canonical environment names, idle expiry and fixed
reject-without-eviction behavior. Structured per-reason rejection telemetry and
broader aggregate metadata/payload accounting remain open.

Verification for fragment duplicate/conflict/alignment/atomic/order/pressure behavior
is now checked against the native tests, rather than inferred from configuration
parsing. IPv4 coverage includes `TestIPv4ExactDuplicateDoesNotRefreshOrConsumeCapacity`,
`TestIPv4ConflictsInvalidateBeforeCapacityAdmission`,
`TestIPv4IdenticalOverlapAndSameOffsetExtension`, the small-nonfinal-fragment and
out-of-order cases, and `TestIPv4PressureRejectsOnlyIncomingWorkAndRecovers`.
IPv6 coverage includes `TestIPv6OverlapBarrierAndDuplicateRetention`, malformed and
out-of-order cases, `TestIPv6AtomicIndependentOfPressureAndConflict`,
`TestIPv6AtomicCaptureWithReassemblyDisabledAndPending` and
`TestIPv6CapacityDoesNotEvictAdmittedScopes`. Shared-pool and concurrent-scope tests
prove IPv6 limits are not multiplied by correlation scopes. All these native cases
passed in the full capture normal and race suites.

Validation: `make GOFLAGS=-p=2 test build-matrix verify-no-li` passed on the final
implementation, including all-tag tests, the 129.385-second integration package,
LI packages, supported non-CUDA build partitions, vet and non-LI exclusion. Full
capture and all five command package suites passed normally and under the race
detector. Full hunter, processor and local-source race suites also passed; direct
constructor/source regressions verify refusal before persistent state, buffers or
backend discovery and successful failed-owner cleanup. `make manual-check manual`
passed, including 47 tool tests and 6189/6189 current messages translated in each
Catalan/German catalog. The affected rendered performance/configuration pages were
checked in English, Catalan and German. No CUDA, live-interface or native Windows
qualification is claimed. Plan status after this increment: 125 checked, 155 open.

### Reliable raw loss progress during blocked data admission

`packetforwarding.Stream.SendNext` now revisits pending exact loss coverage even
when its ordinary-data admission callback is already blocked by PAUSE or SLOW.
It bounds each admission wait with a child context using the existing 100 ms
maintenance cadence. Only that child's direct deadline-exceeded result is retried
while the parent remains active; cancellation, unrelated deadline errors and joined
errors remain terminal. No detached waiter or additional sender is introduced.

Keep at most one decoded pending batch across waits instead of rereading retained
payload on each retry. Revalidate it after expiry/loss collection and before send,
so an evicted or expired staged record cannot acquire new custody. Loss reports
retain their original source/session/epoch/destination identity and exact snapshot;
only a matching authenticated receipt commits retirement. An old receipt cannot
clear later loss. Admission timeouts and loss-only custody do not debit the data
pacer or increment forwarded packets. Existing stream/policy readiness barriers,
receipt timeouts and cancellation remain in force. No wire/storage/API/dependency
or operational default changes accompany this correction.

The prior combined raw/event progress task is split into its two required products;
the raw task is checked and the full event task remains open. Current event carriers
are immutable ordered batches with cumulative offer/ACK frontiers. Sending a later
carrier past retained payload would permit unsafe retirement of unsent data. This
increment changes neither their ordering nor their PAUSE behavior. Complete event
loss progress requires independently proven receipt authority, compatible processor
and relay handling, bounded durable recovery and actual loss publication; merely
allowing a later carrier through the sender is insufficient.

New signed-receipt tests exercise loss appearing after data is already blocked,
wrong coverage, repeated old receipts with newer outstanding coverage, resume,
parent cancellation, expiry/eviction and strict error propagation. A real
Manager/packetforwarding gRPC integration uses a private spool and signed receipts
to prove both PAUSE and SLOW waits preserve pacing and forwarding counters, loss
custody continues, and payload Send alone cannot increment successful custody.
English operator guidance and both translated editions describe the distinct raw
and event behavior.

Validation: `make GOFLAGS=-p=2 test build-matrix verify-no-li` passed, including
all-tag tests, LI packages, supported non-CUDA package/build partitions, vet and
non-LI exclusion. Full packetforwarding normal tests passed, and its full race suite
passed with three repetitions. The real forwarding integration passed normally and
under the race detector with three repetitions. `make manual-check manual` passed,
including 47 tool tests and 6191/6191 current messages translated in each Catalan
and German catalog. Both new paragraphs were checked in all six affected rendered
chapter pages. No CUDA or live-capture qualification is claimed. Plan status after
this increment: 126 checked, 155 open; the added task count reflects separating the
previous combined raw/event requirement, with event progress still required.

### Warning interpretation and cumulative capture-loss sampling

Preserve the existing hunter status warning thresholds and integer-floor semantics:
occupied queue slots/capacity greater than 80 integer percent, or cumulative legacy
reported drop outcomes/original capture records greater than 10 integer percent.
The latter is a pressure heuristic with differing populations, not deduplicated
original-packet loss. An exact 128-bit product comparison avoids overflow without
changing the existing 10.99/80.99-percent boundary behavior. Existing heartbeat
debug diagnostics identify that basis. A zero denominator supplies no ratio and
cannot itself trigger that heuristic; terminal faults and the other status rules
retain priority.

TUI diagnostics keep kernel/backend, capture buffer, queue, hunter, transport and
detail-feed populations separate. Legacy numeric summary getters remain compatible,
but an all-stage sum is not presented as a packet-loss percentage. JSON exports
include separate counters, an unavailable aggregate percentage flag and a definition
of the compatibility values. Kernel ratios use their own backend receive population,
never TUI detail ingress. Detail retention continues to use its own detail population.

Remote reported-drop pressure ratios use available received source snapshots with
positive captured-record denominators, explicitly identify the contributing source
count, and retain the old-peer unknown-availability distinction. A reported zero
numerator with a positive known denominator remains zero. Missing, explicitly
unreported or zero-denominator samples remain unavailable with neutral diagnostic
health; they do not become green zero-loss samples. Checked additions invalidate
fleet ratios and total-count presentation on overflow rather than displaying wrapped
aggregates. Existing visual thresholds are unchanged. These cumulative snapshots
are not sliding-window or per-second rates and do not establish freshness, metric
epochs or sticky producer-counter saturation.

Hunter capture-buffer loss sampling now records the buffer identity with its last
sample. On replacement, account for the old unsampled tail and all refusals from
the new buffer, regardless of whether its count is lower or higher. After the
periodic sampler joins, join capture ownership and sample the final tail, including
runs ending before the first maintenance tick. Repeated sampling cannot add the
same counts twice. Capture heartbeat `packets_processed` now reads one cumulative
atomic instead of summing flushed and in-flight counters during transfer. It counts
logical outputs handed to buffer admission, including refusals, rather than backend
originals or successful delivery.

Validation of these telemetry corrections compiles against the committed API
definitions using a read-only Go overlay. No event protocol implementation, new
wire fields, dependencies, warning thresholds or flow-control policy are introduced
by this increment. Counter saturation, complete metric epochs, full original
packet-loss accounting and the uncompleted broader lifecycle rows remain open.

Validation: `make test build-matrix verify-no-li` passed with `-p=2` and the
committed-API overlay, including all-tag tests, the 130.873-second integration
package, LI tests, supported non-CUDA build/package partitions, vet and non-LI
exclusion. Full capture and connection normal/race suites passed. Hunter
capture-loss/original-record regressions passed with three repetitions normally
and under the race detector. Full TUI component normal/race suites and full TUI
and watch normal suites passed. `make manual-check manual` passed, including 47
tool tests and 6195/6195 current messages translated in each Catalan/German catalog.
All nine affected rendered pages were checked across the three editions, including
the final capture-heartbeat paragraph and removal of the stale summed-loss claim.
No CUDA, native Windows or new live-capture qualification is claimed. Plan status
after this increment: 127 checked, 154 open.

### Checked offline timestamp and interface-snaplen validation

Classic PCAP readers validate the fractional field before scaling: microseconds
must be below 1,000,000 and nanoseconds below 1,000,000,000. This removes unsigned
multiplication wrap and silent normalization of malformed fractions. Both byte
orders and both supported precisions retain their valid boundary values.

PCAPNG timestamp conversion retains exact 128-bit fractional scaling and now adds
the signed interface offset before checked narrowing. A raw quotient above the
signed range can still be valid after a negative offset; retain that cancellation
rather than rejecting the unsigned input prematurely. Reject genuine seconds
addition overflow and the upper bound where Go time's internal epoch addition
cannot represent the result. Preserve valid negative timestamps, the minimum Unix
seconds representation, and wide timestamps outside the narrower signed UnixNano
range. Existing offline records, sort keys and compact rows use separate seconds
and nanoseconds; no new nanosecond-range or calendar-year gate is introduced.

Enhanced and obsolete PCAPNG packet blocks reject captured lengths above a
nonzero interface snaplen before pcapgo accepts their payload. Zero or large
snaplen values retain the existing bounded record-allocation rules. Invalid
packet timestamps, snaplen and ordinal bounds cannot replace the prior packet
locator/timestamp or advance the accepted ordinal. Cursor integration tests verify
unchanged source sequence, previous timestamp, maintenance time and IPv4/IPv6
expiry high-water marks after rejection.

Actual ordered-stream tests deliver an earlier valid record before returning a
later malformed-input error. Indexed preparation returns no partial base and
releases its task storage charges. Wide/negative/cancelled-offset values survive
preparation and replay with exact seconds/nanoseconds. English file-mode guidance
and the Catalan/German editions document the acceptance boundary. Existing source
order, file argument/section/interface limits, input-change detection, GZIP modes,
finite hunter lifecycle/drain, transport/output timestamp-domain reconciliation
and local tap integration remain separate open work;
this does not expose hunter file flags before those owners are wired. Storage,
normalization and analysis labels, dependencies and wire formats are unchanged.
Validation compiles against committed API definitions through the read-only Go
overlay, excluding unrelated protocol drafts.

Validation: `make test build-matrix verify-no-li` passed with `-p=2` and the
committed-API overlay, including the all-tag and LI suites, supported non-CUDA
build/package partitions, vet and non-LI exclusion. Full capture normal and race
suites passed; focused core and actual reader/preparation integration race tests
passed with three repetitions. `make manual-check manual` passed, including 47
tool tests and 6196/6196 current messages translated in each Catalan/German catalog.
The new paragraph was verified in all three rendered editions with 33 text checks.
No new live-capture, CUDA or native Windows qualification is claimed. Plan status
after this increment: 128 checked, 154 open.

### Finite shared file-source runner and direct input identity checks

`RunOfflineSourceOrderStream` supplies one finite pass in file-argument order,
retaining duplicate paths and backward capture timestamps. Path-only descriptors
avoid eagerly opening every input. Sequential header/filter preflight closes each
input before opening the next; activation occurs only after every input prepares
successfully. Execution reopens each argument against its saved metadata baseline.
The existing shared limit of 64 arguments remains in force. This prerequisite
does not expose hunter/tap file flags or claim the proposed configurable budgets.

The unbuffered packet handoff applies cancellable backpressure and joins the
consumer before returning. Consumers must honor cancellation. Earlier accepted
records remain delivered when a later input fails; early consumer termination
does not silently declare an incomplete pass successful. The first genuine source
failure is published before fault-induced cancellation and reader cleanup. A valid
physical read is counted before BPF, transformations or subsequent cancellation.

The pass freezes IPv4/IPv6 and ESP settings before activation, rejects unsupported
live/dynamic options and backing-registry contexts, and creates no task-owned
temporary files. Generic mode preserves fragments; explicitly enabled reassembly
uses the existing bounded normalization path. Excluded records still advance the
pass capture-time high-water mark, independently of original backward timestamps.
Configured source identity gets a fresh physical epoch each invocation, with file
argument and available section/interface facts. Packet provenance retains the raw
physical ordinal and original/effective capture context without claiming a backing
locator when none exists. Existing ordered/indexed reader defaults remain intact.

Direct offline cursors now compare the opened regular file and named path against
their original identity, size and modification time before and after reads. This
detects replacement, removal, growth, truncation and observed timestamp changes,
including a change during the EOF read. Input-change failures cannot be swallowed
as clean EOF; non-EOF reader failures retain their independent causes. These are
metadata checks, not a cryptographic content snapshot. Registry-backed readers
retain their existing guards. The English, Catalan and German manuals explain the
direct-reader behavior and its limitation.

Hunter/tap source selection, finite lifecycle/drain, analysis finalization, replay
passes and pacing, multiple PCAPNG sections/interfaces, remaining compressed-input
validation and configurable budgets stay open. Wire protocols, dependencies and
capture-loss policy are unchanged. Required Go checks use committed API definitions
through a read-only overlay, excluding the unrelated pending protocol drafts.

Validation: `make test build-matrix verify-no-li` passed with `-p=2` and the
committed-API overlay, including the all-tag suite, the 127.935-second integration
package, LI tests, supported non-CUDA build/package partitions, vet and non-LI
exclusion. Full capture normal/race and pcaptypes race suites passed; focused
finite-runner integration tests passed normally and with three race repetitions.
The actual EOF-mutation regression preserves `offline.ErrSourceChanged` without
an EOF sentinel. `make manual-check manual` passed, including 47 tool tests and
6197/6197 current messages translated in each Catalan/German catalog. All three
affected rendered pages passed 12 text checks. No new live-capture, CUDA or native
Windows qualification is claimed. Plan status: 130 checked, 154 open.

### Bounded gzip PCAPNG and compressed-stream completion

Direct readers now unwrap one outer gzip layer before selecting the bounded PCAP
or PCAPNG parser. Registry-backed readers already inflated that layer and now
accept PCAPNG without a second inflater. Nested compression remains an explicit
unsupported-format error. The same framing, timestamp, snaplen, record and
section/interface checks apply to compressed and uncompressed captures; no new
whole-file direct-reader allocation or temporary spool is introduced.

Gzip members are one decompressed capture stream, including a capture header or
payload split between members and an empty final member. The existing gzip
reader's completion checks reject bad CRC, uncompressed-size mismatch, truncated
trailers and trailing garbage. Corruption in a later member cannot turn into
clean EOF. Direct streams can deliver the accepted prefix before returning the
later compression failure; an actual finite source-order runner test covers this
path for PCAPNG. Indexed preparation validates compressed input before publishing
a base and releases charged storage after refusal, including inflation that
exceeds the configured disk budget. Independently compressed complete PCAPNG
captures do not bypass the current multiple-section refusal.

The backing test now verifies exact gzip-PCAPNG bytes, capture timestamp,
provenance and payload lookup rather than asserting that this format must be
unsupported. English, Catalan and German guidance documents the expanded format
support, member semantics and completion errors. No hunter/tap file flags,
wire-protocol changes, dependencies, unlimited replay or new resource defaults
are introduced. The broader file lifecycle and qualification tasks remain open;
their required drain and cursor-preserving policy seams are recorded above.

Validation: `make test build-matrix verify-no-li` passed with `-p=2` and a
read-only committed-API overlay excluding unrelated protocol drafts. This includes
all-tag and LI suites, supported non-CUDA binary/package partitions, vet and
non-LI exclusion. Full capture normal/race suites passed; focused gzip completion,
provenance and preparation tests passed. `make manual-check manual` passed,
including 47 tool tests and 6198/6198 current messages translated in each
Catalan/German catalog. The three affected rendered pages passed 12 text checks.
No new live-capture, CUDA or native Windows qualification is claimed. Partial
reads or cancellation do not validate unread gzip trailers. Plan status:
131 checked, 154 open.

### Finite capture-manager ownership and cancellable queue admission

`PacketBuffer.SendBlockingContext` now accepts a producer context for both lane
serialization and capacity waits. All sending methods share one cancellable
admission gate, preserving the existing TCP predecessor ordering across regular
and priority lanes. Input closure stops blocked admissions before joining senders;
it does not cancel the merger, which drains every successfully admitted packet.
Interactive pause is an explicit unsupported-admission error for the finite API.
Waiting, cancellation and input closure do not manufacture overflow or demotion
counts. Legacy blocking admission retains its boolean interface and pause outcome.

The hunter capture manager accepts an internal copied `OfflineFiles` list and
owns exactly one argument-order pass. Configuration rejects mixed live/file
sources, incompatible live options, missing capture identity and existing reader
limit violations before allocating its queue. All-input preflight precedes
activation. The source feeds the stable queue through cancellable admission and
closes only its inputs after the reader and handoff consumer join. Capture epoch
ownership remains available while accepted packets drain. `Completion` snapshots
bind to one generation, wait without holding lifecycle locks and preserve the
joined source result independently of a waiter's cancellation. Source completion
does not imply downstream processing or delivery completion.

Files do not install live processor-address exclusions or resolve peers for
capture restart. Unsupported restart, post-activation initial filter replacement
and second start are rejected before stopping or rewinding a pass. These refusals
do not replace the required future cursor-preserving policy boundary. Explicit
quiescence still cancels and joins the active owner. Live capture retains its
existing restart path and checked completion semantics.

The manager integration exposed an accepted-prefix race in the shared finite
runner: after a later read failure, fault-induced child cancellation could reject
an earlier record already handed to the consumer. Source faults now close input
and allow that handoff to finish; parent cancellation and consumer failure still
stop the pass. Consumers must finish on input closure and honor cancellation.
The source failure remains published before reader cleanup and is returned after
the consumer joins.

Command source selection, hunter-wide processing/delivery barriers, tap parity,
capture-time protocol finalization and complete replay/policy support remain
open. No command flags or operator configuration are exposed by this internal
ownership increment; the manual content is unaffected.

Validation: `make test build-matrix verify-no-li` passed with `-p=2` and a
read-only committed-API overlay excluding unrelated protocol drafts, including
all-tag/LI suites, the 124.564-second integration package, supported non-CUDA
binary/package partitions, vet and non-LI exclusion. Full capture/pcaptypes race
suites passed against the same overlay after the shared drain fix. Full tagged
capture-manager normal and race suites passed, with three race repetitions;
independent actual-file manager integration tests also passed normally and with
three race repetitions. Admission tests cover caller cancellation at the gate and
capacity wait, input closure across all sending methods, mixed TCP/SIP ordering,
unsent tracking cleanup and concurrent sender/closure accepted-tail equality.
No new live-capture, CUDA or native Windows qualification is claimed. Plan status:
133 checked, 154 open.

### Finite local-source, processor and TCP EOF ownership

`LocalSourceConfig.OfflineFiles` supplies an internal copied argument list. Its
finite path freezes typed normalization settings, preflights inputs, uses the
shared source-order runner and cancellable packet admission, then closes packet
inputs after the producer joins. One raw ingress worker preserves file processing
order; live detection parallelism retains its existing configuration. Finite batch
publication serializes sequence assignment and channel send and applies
cancellable backpressure. Normal EOF and later corruption both drain the accepted
prefix and final partial batch before closing `Batches` and returning the joined
source result. Invalid configuration also closes the owned batch stream.

Live detection worker count is now resolved synchronously before the packet
buffer, metrics and capture goroutines launch. Initial and replacement batching
owners reuse that snapshot. This closes the startup race exposed by the existing
duplicate-Start test writing Viper after capture had finished while batching
still read worker configuration. The test remains intact; additional blocked-open
and real policy-replacement barriers verify that later Viper writes cannot change
the running owner's worker count. Existing live defaults and finite single-worker
semantics are preserved.

Finite normalization uses the capture adapter for timestamps and provenance,
avoiding a protobuf timestamp round-trip. Valid epoch-zero and wide local
timestamps remain exact; file envelopes carry `SourcePCAPReplay`, and batches
carry `HistoricalReplay` so recorded evidence cannot rearm current capture through
the existing historical guards. This does not qualify every downstream wire or
output timestamp domain. Startup filter composition precedes activation; later
capture-policy replacement that would rewind a file remains unsupported.

Configured SIP/media policy products carry their original capture information
through normalization. Learned selections retain the selected domain envelope,
capture evidence, proof bytes and release checks instead of projecting through a
wire packet and normalizing again as live capture. Independent learned fallbacks
retain the same file facts. Learned domain stamping uses only an explicitly
configured runtime domain for the reader's interface name (the file basename);
full path, file-argument and physical-record identity remain separate facts.

`Processor.Start` receives both normal and failed local-source completion and
keeps processing/output owners alive until the accepted local batch stream
finishes. The tap runtime observes normal processor return as well as errors and
joins the processor after caller cancellation. File composition omits live
transport self-exclusions, including upstream exclusion-refresh callbacks.

An optional `TCPAssemblerFinisher` owns EOF flush, parser/orchestrator joins and
closure of its injection channel. A dedicated finite injection consumer remains
alive until that closure, including callback release during cancellation. Finite
tails retaining an `AfterProcess` callback flush promptly, rather than waiting for
a batch timer or an EOF channel whose producer is itself waiting for that
callback. Completion callbacks run after policy/publication locks are released.
Capture and finisher errors remain joined instead of masking a later genuine
failure with an earlier cancellation.

Tap routing uses the existing draining SIP factory at EOF and an owned context
for parser and orchestrator abort. Normal finalization joins before cancellation;
explicit stop cancels before joining. Routing start links caller cancellation
early enough to release a blocked parser or terminal sink, rather than waiting
for deferred command cleanup. Legacy handler construction retains its prior
background-context default. Native tap TCP reassembly derives replay aging from
supplied file facts.

Local retirement discards have a separate `RetirementDiscards` packet counter;
compatibility drop totals include it, while the new cancellation path does not
increment `BatchChannelDrops`. Existing processing/policy drop aliases and full
wire stage publication remain open telemetry work. No command file flags are
exposed yet. Hunter-wide delivery drains, complete protocol capture-time clocks,
cursor-preserving semantic policy updates, reader budgets and remaining file-mode
qualification stay open. This internal API increment changes no manual content.

Validation: `make test build-matrix verify-no-li` passed against the final
worker-snapshot and policy-product implementation with `-p=2` and a read-only
committed-API overlay excluding unrelated protocol drafts. This includes all-tag
and LI suites, the integration package, supported non-CUDA binary/package
partitions, vet and non-LI exclusion. Full source normal/race suites pass after
the startup race fix. Final full tap and processor race suites also pass against
the committed-API overlay. Focused startup barriers and finite policy/proof tests pass
with three race repetitions. Independent actual-source/processor integration
tests pass normally and with three race repetitions; native tap EOF, final
terminal callbacks, abort ownership and runtime completion tests also pass with
three race repetitions. Tap-only focused compilation and legacy handler
constructor regressions pass. Native terminal-tail tests use a configured
one-hour batch timeout to prove completion comes from drain ownership, not the
timer. Epoch-zero and wide local times retain original file/record facts through
ordinary, configured SIP/media, learned selection and independent fallback paths.

The optional full tap race suite with three repetitions exposed existing
Viper/flag fixture state failures on later repetitions, also reproduced with all
new tests excluded; it is not a new acceptance gate. The full single-pass tap
race suite and repeated focused new tests pass. No new live-capture, CUDA or
native Windows qualification is claimed. Plan status: 135 checked, 154 open.

### Hunter replay provenance and reliable capture authority

Hunter and forwarding normalization recognize supplied file paths, immutable
packet provenance and stamped file scopes. They retain original file facts and
exact local capture times, including epoch zero and dates beyond the wire's
nanosecond range. Live callers retain their existing missing-time fallback.
Full `PacketInfo` forwarding carries original provenance beside immutable
selection proof bytes, direct/inherited IDs and producer revalidation. Existing
packet-only callers recover available stamped scope facts without inventing a
physical ordinal or locator.

VoIP ingress uses the same file distinction for TCP assembly, SIP policy and
immediate selected media. Synthesized SIP packets retain the completing record's
capture context, physical ordinal and original capture metadata, mark their
provenance derived, clear the original segment locator and describe their own
effective capture metadata. The optional full-info forwarding boundary preserves
these facts through hunter selection while retaining legacy callback support.

Reliable connection setup freezes live versus file origin independently of
sequence freshness. Newly produced file batches remain historical on the first
connection and replacements. Existing connection backlog remains historical for
both source kinds. This uses the existing transport authority field and does not
change batch bytes or receipt identity. An authenticated sender/processor test
produces a fresh SIP batch after connection readiness, verifies its custody
receipt and processing, and proves it cannot create live media rules. The live
control creates those rules from equivalent traffic.

Legacy overflow recovery conservatively marks decoded batches and packets as
replay, even when the current owner is live. The existing disk encoding cannot
recover file locators or wide capture times; the decoder leaves those facts
unavailable. A batch containing replay keeps that broad classification without
rewriting its individual packet origins.

This prerequisite does not expose file commands or complete hunter EOF/delivery
ownership. Buffered RTP's packet-only retention, general legacy wire provenance,
wide output timestamps, event-mode finalization and protocol clock qualification
remain open. No manual content changes are required by these internal boundaries.

Validation: final full capture-adapter, hunter, forwarding, reliable-sender, VoIP
and processor race suites pass against a read-only committed-API overlay. New
replay, native SIP, immediate media and scope-fallback tests also pass with three
race repetitions. Hunter-only and tap-only focused VoIP partitions pass. The
authenticated reliable sender/processor scenario passes normally and with three
race repetitions; legacy disk tests exercise a real overflow write/read and the
production decoder. These checks qualify the stated internal boundaries, not
command file support or complete wire provenance.

Final `make test build-matrix verify-no-li` passes with the same committed-API
overlay and `-p=2`: all-tag and LI tests, integration tests, supported non-CUDA
partitions, vet and implementation exclusion. No new live-capture, CUDA or
native Windows qualification is claimed. Plan status: 136 checked, 154 open.

### Finite reliable hunter source, protocol and custody completion

An internal copied `hunter.Config.OfflineFiles` selection now reaches the hunter
capture manager. Validation precedes store construction and live backend setup,
rejecting explicit live inputs/options, invalid paths and unsupported delivery
profiles. This internal composition currently requires reliable packet mode
without event fallback. Command file flags, shared command source selection,
event output and best-effort finite completion remain open.

Finite activation waits for registered processor policy and ingress readiness.
Initial ordinary and signed capture-policy composition validate without starting
readers or discarding records. Only then does the capture owner begin its single
pass. Later replacement is refused before quiescence, semantic mutation or
historical replay; the refusal stops old authority and leaves durable output
recoverable. Cursor-preserving policy replacement remains unimplemented.

File activation and policy publication share an ownership mutex. Ordinary
effective/desired/pending filter state and initial readiness publish inside the
selected installation callback, before its producer boundary opens. Failed
installation or coordination restores prior manager and matcher state. Finite
installation failures cancel authority before releasing the mutex; activation
checks cancellation under the same mutex before selecting its effective BPF.
This closes the readiness-to-activation window for control subscription updates.

Reader completion joins capture and closes its inputs. A separate forwarding
`ProductionDone` signal follows protocol finalization and the final partial
batch's sink return. The hunter then freezes the spool's final sequence and
keeps transport alive until verified custody and exact confirmed loss coverage
retire the tail. Pending records or losses, changed identity/sequence, uncertain
durability and storage cleanup faults cannot count as completion. Cancellation
still joins owned workers and retains unreceipted durable work.

A file read failure is latched separately from terminal storage or authorization
failure. It reports error health while accepted processing and receipt delivery
continue, and returns after the accepted prefix drains. Terminal faults preserve
their immediate stop behavior. EOF and source-error return leave the caller's
parent context active.

The hunter's optional custom-processor EOF finisher runs before the final seal.
Command-owned VoIP processors and scoped routers implement it with a draining
native SIP factory, parser/orchestrator joins and owned maintenance workers.
Normal EOF joins before cancellation; abort propagates cancellation before
joining. Existing constructors retain their defaults, while explicit context
constructors bind asynchronous forwarding to the owner. Command cleanup no
longer waits for another signal after `Hunter.Start` returns normally.

Packet and batch serialization now check the signed nanosecond wire range.
Representable capture times, including Unix epoch zero, round-trip exactly;
unsupported dates return an explicit error instead of wrapping. The historical
live missing-time sentinel remains supported. This does not add wide timestamp
wire support or qualify every optional protocol metadata timestamp.

Actual finite PCAP tests use authenticated processor registration, reliable
ingress and verified custody receipts. They cover clean EOF, a corrupt suffix
after accepted originals, initial processor BPF before the first record, and
cancellation during a blocked post-commit receipt with origin-spool recovery.
A blocking custom EOF finisher proves capture completion alone cannot complete
the hunter; releasing its final packet leads through the final seal to an actual
receipt before return. Native VoIP tests separately join final TCP messages and
blocked forwarding sinks, including scoped owners and cancellation.

Validation: final `make test build-matrix verify-no-li` passes with `-p=2` and a
read-only committed-API overlay. This includes all-tag and LI tests, the project
integration package, supported non-CUDA partitions, vet and LI exclusion. Final
full command/hunter/capture/connection/filtering/forwarding/adapter/VoIP race
suites pass. Focused finite owner, actual receipt, policy activation/publication,
native EOF and timestamp-boundary tests pass with three race repetitions; the
hunter-only native command partition also passes. Timestamp coverage separates
true epoch zero from the live missing-time sentinel and verifies rejection of
unsupported replay dates. No new live-capture, CUDA or native Windows
qualification is claimed.
Plan status: 137 checked, 154 open.


### Ordered file selection through hunt and tap commands

Repeated `--read-file` now selects a finite pass for hunt and tap, including
protocol subcommands. Paths retain argument order, duplicates and literal commas.
Native YAML lists use `hunter.offline.files` or `tap.offline.files`; their exact
environment variables accept one CSV record, including quoted comma paths.
CLI selection overrides environment, then native configuration. Explicit empty
lists, nulls, empty paths, nonregular files and more than the existing 64-source
bound fail before runtime construction.

File selection suppresses omitted live defaults. Explicit interfaces, snaplen,
promiscuous mode and kernel capture-buffer settings conflict even when equal to
their defaults. Enabled RTP eBPF admission is rejected before session/debug setup;
child-command flags participate in the same precedence as parent settings.
Regression tests cover both directions of CLI overrides over environment and YAML.

Hunter file input currently requires explicit reliable packet delivery and its
existing secure custody/store configuration. Tap file input supports local
outputs; upstream forwarding is rejected before processor construction. Tap's
source configuration hook is validated again before construction. Event and
best-effort hunter completion, upstream replay authority and the remaining file
clock/resource/reader work stay open.

All seven protocol configuration builders, including RADIUS, pass. Actual tap
commands using repeated flags, YAML and quoted CSV environment input each finish
at EOF and write four exact packets from a duplicated two-record file, retaining
original lengths and timestamps in argument order. Actual command conflicts fail
before processor startup, including same-default live options and enabled eBPF.

Final `make test build-matrix verify-no-li` passes with `-p=2` and the read-only
committed-API overlay: all-tag/LI tests, integration tests, supported non-CUDA
partitions, vet and LI exclusion. Full hunt, tap and shared command-helper race
suites pass. `make manual-check manual` passes, including 47 manual checks and
all three editions; Catalan and German each cover all 6217 current messages.
Rendered examples and anchors were reviewed. No new live-capture, CUDA or native
Windows qualification is claimed. Plan status: 138 checked, 153 open.

### Replay TCP expiry before record admission

The shared pipeline reassembly engine now advances its replay capture-time
high-water mark and expires idle TCP generations before admitting the current
TCP record. Expiry is inclusive at the configured idle deadline. The native
strict-before cutoff is adjusted internally without modifying original packet
or callback timestamps. An explicit availability state admits valid zero and
pre-year-one timestamps; backward records cannot lower the replay clock.

Replay admission and periodic maintenance serialize clock/expiry changes before
native shard access. Maintenance uses the established capture high-water mark;
wall waits and cancellation do not age accepted replay state. Live maintenance
retains its existing wall-clock behavior, and explicit close finalizes retained
stream contributions once.

[Replay generation tests](../../internal/pkg/pipeline/reassembly_replay_test.go)
cover exact deadlines, late same-tuple continuation, queued gap-tail ownership,
backward timestamps, zero/pre-year-one clocks and maintenance cancellation/EOF.
The full pipeline suite passes normally and with three race repetitions. Review
found no remaining issue. The broader coherent replay-clock and before-every-
record requirements remain open: BPF-excluded/non-TCP clock progress, detector,
media, SMS and mail owners still need ordered clock integration. Optional pacing
and repeated-pass runtime reset remain open.

Final `make test build-matrix verify-no-li` passes with `-p=2` and the
read-only committed-event-API overlay, including all-tag/LI tests, integration
tests, supported non-CUDA partitions, vet and LI exclusion.

### Retirement discard telemetry through status consumers

Hunter forwarding now counts selected pending envelopes abandoned on producer
retirement separately from legacy batch-delivery/drop accounting. Its shared
collector retains the count across forwarding-route replacement. Repeated close
releases selection ownership once and cannot recount the same pending products.
Tap's existing finite-source cancellation count now reaches its batch and local
hunter-status projections. Compatible dropped totals include retirement once;
neither retirement nor a repeated cumulative snapshot adds another capture.

The additive wire fields are optional uint64 `data.BatchStats.retirement_discards`
(field 15) and `management.HunterStats.retirement_discards` (field 46). New source
snapshots report explicit zero. Older source absence remains unavailable through
pipeline conversion, processor heartbeat storage, status/topology responses,
management JSON and remote/TUI conversion. Processor storage and returned status
snapshots detach optional scalar ownership. No-stats heartbeats preserve the last
snapshot; a new legacy snapshot clears field availability, and registration
resets the observation lifetime.

Older readers ignore the additive field while retaining compatible aggregate
counts. A [prior-schema custody test](../../internal/pkg/packetreceipt/retirement_compatibility_test.go)
removes only the new field/synthetic oneof from its descriptor and verifies that
legacy protobuf unknown-field retention preserves canonical packet-batch bytes,
raw custody digest and restored optional presence for absent, zero and nonzero
counts. Existing retained batches are not decorated with later telemetry.
No event wire, receipt identity or storage format revision is introduced.

The TUI displays per-source retirement envelope counts and a fleet summary.
Missing values remain unavailable; mixed populations show a partial observed
sum, and uint64 sum overflow is explicit. These stage values never enter packet
aggregate/rate arithmetic again. Real management heartbeat RPCs and subsequent
status/topology JSON checks distinguish absent, measured zero and nonzero,
including repeat snapshots and re-registration. A real retired forwarder and its
replacement qualify the next live-lifetime heartbeat/batch snapshot.

Focused producer and consumer suites, custody compatibility and full affected
race suites pass. Operator manual examples, units and availability meanings are
updated in English, Catalan and German; `make manual-check manual` passes with
47 checks and 6220 translated messages in each catalog, with rendered examples
reviewed. Review found no remaining issue in this increment. Broader generic-drop
classification, final shutdown/revocation accounting, saturation and guaranteed
final remote snapshot delivery remain open. A terminal remote snapshot may
precede the owner's final close; this field is not a complete shutdown ledger.

Final required `make test build-matrix verify-no-li` passes against the read-only
committed-event-API overlay with `-p=2`, including the integration package. The
initial unrelated fixed-port collision on `127.0.0.1:50064` was rechecked after
stopping; the port was free and the sequential rerun passed without changing the
fixture or acceptance checks. Full affected producer and consumer race suites
also passed. No live-capture, CUDA or native Windows qualification is claimed.
The two broad parent requirements remain open; plan status stays at 138 checked
and 153 open.

### Lifecycle health, pure authority observation and remote diagnostics

Hunter health now gives latched terminal/source faults precedence over stopping,
and stopping precedence over recoverable readiness/authority/pressure warnings.
Idle, connecting, negotiating, retry/cooldown, waiting and unknown states do not
manufacture healthy readiness. Connected hunters must also observe actual source
activation before reporting healthy; production uses the capture owner's atomic
capture epoch without acquiring its lifecycle lock. A source reopen clears prior
activation before provider/open work, while duplicate-active startup refusal
retains the current epoch. Finite EOF is not converted into a source fault.

`CaptureAuthorityStatus` shares the installed-lease eligibility predicate with
capture admission but only reads it. It reports fixed diagnostic codes and never
renews deadlines, advances the wall watermark, latches rollback faults, changes
selection ownership or returns policy content. Expired/not-yet-valid authority,
missing applicable grants, disconnect without offline rights and clock faults
produce recoverable warning health. An installed signed renewal may recover a
nonterminal block; it cannot clear an independent terminal/source failure.
Existing capture-admission watermark and sticky-clock-fault writes stay intact.

Processor registration and connection topology events begin at WARNING pending
an actual source health report. Health-bearing heartbeats remain independent of
optional statistics. Status changes immediately refresh aggregate health even
when filter counts stay unchanged. Re-registration resets the observation
lifetime; stale topology events preserve the actual previous status.

The existing `ProcessorSelectionStatus` field previously stopped at production:
processor storage and status/topology projections discarded it. It now travels
through detached heartbeat storage, management status/topology, JSON, remote
conversion and TUI snapshots, including an owned candidate list and unknown
additive fields. No-stats heartbeats preserve the previous details; explicit new
legacy stats clear unavailable selection details. No new wire field or enum
value is introduced; the WARNING comment now reflects its broader existing use.

Remote Statistics shows reported health separately from connection state,
reason and active/attempt endpoints. It preserves stopping/error reports,
sanitizes and bounds received text, and distinguishes unavailable selection
from an explicitly reported unknown state. `Awaiting source statistics` is
separate from health: a heartbeat without counters can still report health.
Transport details do not prove source activation or current authorization.

Focused tests cover blocked actual capture start/reopen with nonblocking health
polling, exact authority/grant/wall/monotonic boundaries, repeated read-only
observations, actual signed expiry/renewal, terminal/source precedence,
registration/report/stale lifetimes and immutable telemetry snapshots. Actual
heartbeat RPCs reach status and topology JSON with pending, healthy, error,
warning and stopping states; topology and remote conversions retain owned
selection details. Operator documentation and English/Catalan/German manuals
explain the new meanings. `make manual-check manual` passes with 47 checks and
6223 translated messages per catalog; rendered changed pages were reviewed.

The broad health/publication requirements remain open for fencing stale
heartbeat generations, finite-drain status and remote authority/cause diagnostics.
This increment does not claim that a stale heartbeat can prove a replacement
source's health or that all remaining telemetry fields are published.

Final `make test build-matrix verify-no-li` passes with `-p=2` and the read-only
committed-event-API overlay: all-tag and LI tests, integration tests, supported
non-CUDA roles, vet and LI implementation exclusion. Full affected producer,
capture, processor, status-client, remote, shared-type and TUI race suites pass;
focused hunter terminal/source wiring also passes under the race detector.
No live-capture, CUDA or native Windows qualification is claimed. The broad
parent requirements remain open; plan status is 138 checked and 153 open.


### Registration-bound heartbeat ownership and receiver freshness

Negotiated heartbeat generations now reach registration, the frozen hunter
heartbeat worker and the processor's atomic status update. The client validates
selection before publishing readiness, detaches response bytes and freezes its
client/context/hunter ID/token/local generation before launching the worker.
Cleanup clears accepted identity after joining the owner; a failed attempt cannot
reuse a prior token. Legacy selection is explicit and warned, with the weaker
compatibility contract recorded above.

Processor stream admission pins the exact registered record and token. Every
report validates identity, current registration and active stream ownership under
the same lock as health/counter/selection/freshness mutation. Unknown sources,
changed IDs, stale/missing/wrong tokens and concurrent streams receive errors
without a success response or state mutation. Release retires only its own slot.
Production context-aware registration/admission/update methods recheck cancellation
inside ownership locks, including after waiting behind notification publication.

A separate publication lock orders accepted registration, health and stale/removal
mutations through their callbacks without holding the storage mutex during reads.
Topology batching previously launched independent goroutines per flush, allowing
old health to overtake replacement registration. Flushes are now synchronous and
serialized; production callbacks use nonblocking subscriber sends and do not
reenter the batcher. Shutdown joins publication without detached flush workers.

Receiver-owned monotonic activity times drive existing stale and removal
thresholds. Both heartbeats and existing packet receipt refreshes use receipt
time; future/backward source timestamps cannot extend or regress freshness.
No capture timestamp, authentication rule, custody identity/storage or event wire
contract changes. The private registration identity is scrubbed from status
snapshots; public health/statistics retain their existing shapes.

Real mTLS RPC tests use one connection and certificate for old established and
old delayed-first streams across re-registration. They verify rejection and exact
nonmutation of replacement health, source availability, statistics, selection and
freshness; valid replacement reporting, single-stream ownership, ID/token switch
refusal, unsupported negotiation and legacy admitted-stream fencing are covered.
Deterministic manager tests cover token boundaries, removal/re-addition,
cancellation behind publication, exact receive-clock stale deadlines and ordered
status/registration callbacks. Proxy tests force old and replacement batches
through subscriber and upstream cache boundaries, retaining final WARNING.
The full consumer normal suites pass. Documentation and all three manual editions
pass `make manual-check manual`, including 47 checks and 6226 translated messages
per catalog; rendered changed pages were reviewed. Broader generation/lifecycle
and telemetry tasks remain open, especially legacy delayed-first ownership and
final finite-source status publication.

Required verification for this increment passes: `make test` (all-tag and LI
suites), `make build-matrix` (supported non-CUDA role/LI builds, package compile
checks and vet) and `make verify-no-li`. These checks use the committed event API
through a Go overlay; no event wire change is part of this increment. Normal and
race tests pass for the heartbeat helper, hunter connection, processor hunter
manager, topology proxy, processor and status client; manager ownership races
also pass three consecutive runs. Full normal remote-capture and TUI consumer
suites pass. CUDA link builds, privileged live capture and native Windows were
not run and are not claimed. No broad parent task is closed by this increment.

### Acknowledged finite-source status and reliable packet diagnostics

Finite source completion now observes input readiness independently of physical
capture identity. Source EOF degrades readiness while already accepted protocol
output and custody drain; queued originals keep the same epoch and authority
proofs. After source, protocol finalizers and verified custody/loss coverage
settle, clean completion reports STOPPING and source/terminal faults retain ERROR
precedence. The run requests an immediate post-custody heartbeat before transport
teardown and requires that report's own acknowledgment, even if no periodic tick
has occurred. Publication failure returns an error joined with the source cause.
The existing effective SendTimeout bounds this final operation once, independently
of preceding source/producer/custody waits and caller cancellation.

The connection owner has one sender and at most one in-flight report. Each report
uses a stream-local strictly increasing timestamp echo identity; malformed,
unsolicited or mismatched acknowledgments retire the stream. A periodic response
cannot fulfill a later explicit request. Requests wait for an active lane within
their original caller context; an admitted request is not replayed onto another
registration. Its cancellation retires only the frozen child stream and joins
the sender, receiver and cancellation callback before returning. Stale cleanup
cannot clear a successor lane or disconnect its generation. Structured send and
unexpected-failure diagnostics remain available without exposing private tokens.

Existing HunterStats.raw_packets was produced but discarded by the processor.
The processor now clones the optional snapshot on receipt, retains it across
health-only reports and projects it through status, topology and existing CLI
JSON. A stats-bearing report without the field clears it to unavailable;
present-zero stays a measured snapshot, and re-registration resets it. Both
input and public output snapshots are detached from the manager's owner.

Focused real mTLS finite-source tests pass for clean EOF and accepted prefixes
before corruption. They inspect processor status, topology and CLI JSON for
final health, reported statistics, original captured-record counts, acknowledged
sequence and empty retained queue. A withheld final response prevents successful
Start completion after custody settles; cancellation and configured timeout keep
both the original source cause and already settled custody. The EOF finalizer
barrier verifies degraded readiness without revoking queued capture identity.
Connection tests cover pre-tick publication, earlier periodic ACKs, exact report
sampling, blocked Send cancellation, receiver/callback joins, owner replacement,
pre-admission cancellation and malformed ACKs. Full connection normal/race suites
pass; full hunter, processor, processor-hunter-manager and status-client race
suites pass. Focused raw-status manager/RPC race checks also pass three runs.
Manual checks and all language builds pass with 47 regression checks and 6228
translated messages per catalog; changed rendered pages were reviewed in English,
Catalan and German. Broad telemetry ownership, lifecycle and integration tasks
remain open; this increment does not establish total shutdown budgets or complete
all finite-source/event/replay profiles.

Required verification also passes for this increment: `make test` (all-tag and
LI suites), `make build-matrix` (supported non-CUDA role/LI builds, package
compilation and vet) and `make verify-no-li`. All Go checks use a committed-event-
API overlay; no event wire change is included. CUDA link builds, privileged live
capture and native Windows were not run and are not claimed. The overall plan
remains open with its existing broad task boundaries.

### Retained custody age, state availability and sender-owned retirement

Packet-spool status now carries explicit empty/known/restored-unknown/unavailable
age state. Newly committed records retain process-local elapsed origins, removed
only with committed retirement; recovered records never acquire reconstructed
origins. Uncertain checkpoint outcomes keep the last-known state and timing map.
Status reads remain observational, including when the retention clock is beyond
expiry. Existing persisted timestamps, expiry operations, encryption and storage
versions are unchanged, and timing metadata remains bounded by retained records.

Hunter raw status publishes optional spool availability, producer-local sequence
frontiers, retained loss-range count, uncertainty, cleanup-fault presence and
closed state through the existing detached processor/status/topology/JSON path.
Numeric age is emitted only for a known observation. Older absence, modern no
owner, an empty queue and a fresh measured zero remain distinct. Cleanup error
text is not transmitted. The remote client, all three topology ingestion paths,
shared hunter snapshots and Statistics own detached raw-status messages. The
new per-hunter Reliable packet custody section presents availability, last-known
fault qualification, frontiers, queue units, pending ranges and age state without
fleet sums or interpreting the legacy replayed field as retry counts.

Best-effort sender dequeue now transfers one batch into explicit pending owner
accounting. Cancellation before admission counts its selected packet envelopes
once as retirement discards. Successful sends and already counted rejection or
whole-message failure settle pending ownership without a second discard. While
pending, the sender cannot dequeue from either memory or disk, including across
PAUSE/resume; both new-source channels share pause gating and disk reads recheck
it. The persistent shared memory queue remains available to a successor. That
increment left route-owned disk-close, revocation and wider shutdown accounting
open; the later disk-settlement evidence below extends the route-close scope.
It did not change reliable custody ownership or the generic batch-drop alias.

Spool normal/race tests pass for known zero, elapsed progression, backward/invalid
clocks, independent wall expiry jumps, observational checkpoint/state stability,
restored head retirement, uncertain commits and bounded timing metadata. Source,
real heartbeat-to-status/topology RPC and CLI JSON tests pass normally and under
race detection for new optional fields, legacy absence, no owner, pending range
units, closed/restored snapshots and detached copies. Full remote/TUI consumer
normal/race suites pass, including all topology ingestion paths and rendered
availability, units, known-zero, legacy, restored, invalid and uncertain states.
Forwarding normal/race suites pass with deterministic memory/disk dequeue,
SLOW/PAUSE cancellation, successor memory work, failed-send nonduplication,
pre-admission cancellation, repeated close and controlled disk-tick cancel/resume
coverage. Review found and resolved pending-batch replacement by another queue
read; no concrete remaining finding was reported within this increment.

Operator definitions and all configured translations are updated, including
retirement before downstream handoff and the explicit shared-memory preservation
scope. `make manual-check manual` passes 47 regression checks and 6235 translated
messages per catalog; all five affected manual pages were reviewed in English,
Catalan and German. Broader counter saturation, actual attempts/replays and unique
commits, complete queue/disk/shutdown accounting, tap parity and lifecycle tasks
remain open; no broad parent checkbox is closed by this evidence.

Required checks also pass: `make test` (all-tag and LI suites),
`make build-matrix` (supported non-CUDA role/LI builds, package compilation and
vet) and `make verify-no-li`. Go checks use a committed-event-API overlay; no
event wire change is included. CUDA link builds, privileged live capture and
native Windows were not run and are not claimed. Temporary verification artifacts
are removed after the terminal checks; the broader implementation plan stays open.

### Actual reliable send attempts and committed ACK observations

A spool-owned process-local delivery observer now survives raw stream replacement
and publishes a distinct epoch-qualified counter message. Actual embedded batch
Send calls count batch attempts and packet-product attempts, including returned
send errors; readiness, failed validation and blocked admission do not. The
fixed-size sequence tracker distinguishes first observations, known repeats and
unclassified lower-sequence attempts without rejecting data or guessing history
across restart. An explicit observed-attempt flag also handles a first actual
sequence-zero product call without inferring a nonexistent prior send. Loss-only
wire calls have their own counter and never inflate packet attempts.

Packet spool now exposes durable ACK outcomes while preserving its existing
error-return APIs. Newly committed batch ACK progress remains observable when
cleanup or a committed checkpoint reports an error; duplicates, no-ops and
uncommitted/uncertain outcomes do not claim new progress. Exact loss confirmation
reports its own committed change, preserving newer adjacent loss and avoiding
checkpoint rewrites for an unchanged authenticated snapshot. Durable storage and
signature inputs are unchanged. The transport records newly acknowledged batch
and expected packet-product counts inside verified receipt processing, never
from SendNext return or frontier subtraction. Accepted exact cached batch/loss
duplicates count separately without re-ACK, wake or unique-delivery increments.

Delivery counter snapshots and the spool view serialize against the existing ACK
transition with counters-before-spool lock order. Copies are detached, reads do
not expire or retire data, no observer lock covers network Send, and cancellation of a
sender waiter cannot erase a committed receipt observation. Counter arithmetic
saturates and preserves a sticky overflow marker. One observer belongs to exactly
one opened spool; a replacement observer creates a new epoch even with restored
durable identity. Legacy replayed and other legacy counters remain unchanged and
are not substituted for these new measurements.

Hunter setup owns and reuses the observer and cleans up an unassigned spool if
observer creation fails. Final finite source status, heartbeat/status/topology
and existing CLI JSON carry the optional message. Real mTLS finite tests verify
three original packets in one batch yield one batch attempt, three product
attempts and one newly acknowledged batch/three products in final status. Nil
legacy/embedding counters and modern measured zeros remain distinct. Remote
conversion, shared snapshots and all TUI topology paths detach the nested
message; Statistics presents producer/session, destination and receipt scope,
measurement epoch, send/repeat/unclassified attempts, acknowledged products,
accepted duplicate receipts and separate loss counters, without fleet sums.

Full spool normal/race suites pass for committed cleanup/checkpoint errors,
idempotence, exact loss coverage, validation and uncommitted/uncertain outcomes.
Full packet-forwarding normal and three consecutive race runs pass for actual
failed Send, restored/replacement streams, repetition classification, admission
and readiness exclusion, loss-only calls, valid receipts after waiter
cancellation, exact authenticated duplicate handling, invalid controls, actual
post-commit cleanup failure, saturation, observer binding/epochs, detached
snapshots and expired-but-unswept read-only observation. Focused hunter,
processor and CLI status tests pass normally and under race detection. Full
remote/TUI normal and race suites pass, including nested snapshot ownership,
missing epochs, measured zeros, scope labels, all counter units, uint64 extremes,
saturation warnings and bounded received epoch text. Review found and resolved
the first sequence-zero classification edge; no remaining concrete finding was
reported for this increment.

The canonical operator definitions and remote view documentation are translated
in every configured language. `make manual-check manual` passes 47 regression
checks and 6243 translated messages per catalog; changed English, Catalan and
German pages were rendered and reviewed. Broad event-profile delivery metrics,
legacy counter saturation/aliases, complete shutdown/disk accounting, tap parity
and end-to-end qualification remain open; no broad parent checkbox is closed.

Required verification also passes for this increment: `make test` (all-tag and LI
suites), `make build-matrix` (supported non-CUDA role/LI builds, package compilation
and vet) and `make verify-no-li`. Go checks use a committed-event-API overlay;
there is no event wire change. CUDA link builds, privileged live capture and
native Windows were not run and are not claimed. Owned temporary verification
artifacts are cleaned after terminal checks; the full plan remains active.


### Actual bounded batch queue refusal accounting

An additive optional packet-product counter now distinguishes final bounded
best-effort batch queue admission refusal from the mixed legacy
`batch_channel_drops` aggregate. Hunter counts unavailable/failed overflow
retention, including overflow encoding/write failure, once; successful spill is
not refusal. Tap live publication and processor-source queue owners count their
actual full-queue branch. Pre-queue preparation, selection/policy rejection,
stream delivery failure, reliable retention and retirement remain outside the
new counter. The new stage is already included in the legacy aggregate and is
never added again to reported drops. Its arithmetic saturates, its lifetime is
the source statistics owner, and older absent measurements remain unavailable
rather than measured zeros.

The native pipeline adapter and batch snapshots preserve presence and units.
Hunter heartbeat, processor storage and detached snapshots, status/topology,
CLI JSON, remote conversion and every TUI topology ingestion path carry the
optional measurement. Remote Statistics shows the per-source product count and
availability; the old fleet line is labeled legacy processing/delivery. This
counter does not alter rates, selection authority, reliable custody, or flow
control. Batch and heartbeat reports are alternative cumulative snapshots, not
increments. Publication can precede a later refusal, which appears in a later
snapshot.

Normal and race checks cover actual memory-full refusal, full/failed disk
retention, successful spill, overflow encoding failure, nonqueue failure and
retirement exclusion, saturating arithmetic, optional legacy/known-zero values,
detached snapshots, and actual local tap queue refusals projected into virtual
hunter status without doubling totals. RPC tests use heartbeat acknowledgment
as the observation barrier for status/topology/JSON, repeated snapshots,
no-stats preservation, legacy replacement and registration reset. Both additive
telemetry fields survive a modeled older protobuf reader with identical retained
bytes and canonical custody digest. Consumer tests cover all topology paths and
uint64 display bounds. Review findings about ambiguous preparation wording,
legacy labels and subset-inconsistent test fixtures were resolved.

Operator definitions are translated in every configured language.
`make manual-check manual` passes 47 regression checks and 6246 current messages
per catalog; the changed CLI/remote pages were built and visually reviewed in
English, Catalan and German. Broader cause-specific counters, legacy saturation,
complete shutdown/disk accounting, event units and end-to-end qualification stay
open. This increment does not close a broad parent checklist item.

Required verification passes on the final increment: `make test` (all-tag and
LI suites), `make build-matrix` (supported non-CUDA role/LI builds, test-package
compilation and vet), and `make verify-no-li`. Required make invocations pass
`GOFLAGS=-overlay=/tmp/lippycat-queue-verify/overlay.json` as an explicit make
argument so the committed event API overlay is retained. Go consumer/race checks
use the same committed API; no event wire change is included. The projection
fixture is self-contained across processor, tap and all partitions. CUDA link
builds, privileged live capture and native Windows were not run and are not
claimed. Owned temporary verification artifacts are cleaned after the checks;
the full plan stays active.


### Transient disk ownership settlement on route retirement

Production connection cleanup now closes the retired forwarding manager after
both its sole sender and connection-scoped producer owners join, before dropping
the old manager or permitting successor setup. Forwarder close serializes with
the complete batch seal/admission boundary, fences later producer admission and
settles detached current-batch and unread admitted disk products exactly once.
It releases local selection callbacks outside both admission/batching locks.
Shared memory queue work remains available to the successor; shared capture
RADIUS ownership is preserved. Already dequeued sender cancellation and unread
disk backlog are distinct owners and never retire the same products twice.

The transient disk buffer keeps an in-memory ledger only for accepted records
and unresolved cleanup artifacts. Each accepted entry records its original
packet-product count and retained bytes. A successful read transfers its product
ownership to the sender and returns no discard settlement. Missing, corrupt,
truncated, oversized, trailing-data or count-changed records settle the known
admission count once as a legacy post-capture failure; normalization failure
settles the transferred batch count at the forwarding boundary. Unknown records
cannot be forwarded or converted into guessed packet counts. They produce
record-unit diagnostics, independently of packet-product counters. None of
these read failures is queue refusal or route retirement.

Disk close reports only newly abandoned admitted packet products as retirement.
Repeated close reports no new products and preserves cleanup errors. Write
failure never admits the incoming batch, and failed partial writes are not
recounted later as retirement or unknown records. Exclusive file creation and
sequence reuse after successful failed-write cleanup prevent append to partial
artifacts. Short writes and close errors are handled; the existing read-size
bound is enforced before admission. Empty-file handling no longer recursively
locks the buffer. Byte subtraction uses admission charges, avoiding corruption
underflow. A failed live removal retains its charge and blocks further disk
admission rather than freeing capacity occupied by an unresolved artifact.
Normal successful reads remove ledger entries, and ordinary failed admissions
do not accumulate historical tombstones.

This changes no disk wire format, durable spool, receipt identity, packet/event
API or default resource limit. The disk buffer remains transient best-effort
storage, including its existing sync-warning behavior and explicit startup
cleanup of previous-run files. Startup and retirement cleanup failures are
surfaced. The in-memory ledger supplies no recovered packet count after process
restart. Counters remain cumulative snapshots through the existing processor
and remote paths; no new post-close remote publication guarantee is claimed.

Normal and race checks cover actual queue-to-disk overflow with variable batch
sizes, queued disk retirement, pending-disk cancellation plus remaining backlog,
shared-memory successor work, repeated close, producer seal/admission barriers,
reentrant callback release and production cleanup blocked on sender and producer
joins. Buffer tests cover known/unknown corruption, missing and changed records,
FIFO progress after failure, cleanup-fault byte charges, exclusive-create retry,
late writes, saturation and closure errors. Instance-local writer fault tests
create real files and exercise partial and short writes, failed close and failed
unlink; no failed admission is fabricated as accepted custody or counted twice.
Review findings about historical tombstones and capacity after failed deletion
were resolved, and the partial-write cleanup path received direct coverage.

Operator definitions and all configured translations are updated.
`make manual-check manual` passes 47 regression checks and 6247 current messages
per catalog; all nine affected English, Catalan and German chapter editions were
rendered and reviewed. Broader revocation/final shutdown accounting, aggregate
counter saturation, tap lifecycle parity and final remote status requirements
remain open; no broad parent checklist item is closed by this increment.

Required verification passes on the final implementation: `make test` (all-tag
and LI suites), `make build-matrix` (supported non-CUDA role/LI binaries,
test-package compilation and vet), and `make verify-no-li`. Affected buffer,
forwarding and connection packages pass full race suites together. Required
make invocations supply `GOFLAGS=-overlay=/tmp/lippycat-disk-verify/overlay.json`
as an explicit make argument; all Go checks use the committed event API, and
neither event draft is included. CUDA link builds, privileged live capture and
native Windows were not run and are not claimed. Owned temporary verification
artifacts are removed after terminal checks; the full plan remains active.


### Retired hunter mutations and tap asynchronous policy ownership

Closed hunter forwarding managers now reject observed callbacks and every
processing/policy mutation wrapper before invoking user or protocol mutations,
independently of ordinary permissive capture or later renewed shared authority.
Close first joins authorized processing and fences admission under the processing
and batch locks, releases those locks, and only then joins sealing and settles
custody. A separate settlement flag preserves idempotence. This order permits a
sealing release hook to enter the processing boundary without deadlock; local
selection releases and owned RADIUS cleanup remain outside the fences. A retired
raw consumer exits before learned selection or protocol state processing and
leaves later shared capture-buffer work for a successor.

Real hunter/SIP integration uses actual source generation stamps and exercises
sticky selection, registry lifetimes and SDP endpoints in both ordinary and
provenance-required modes. Delayed callbacks through a retired producer cannot
create a new call or change an existing call after authority resumes. A live
successor still accepts its applicable observations and continues existing call
and SDP correlation. Processing refusals retain the existing callback-unit legacy
accounting; no packet-product count is inferred from an asynchronous callback.
No queue-refusal or retirement counter is substituted for that refusal.

Tap's native routing implements an optional source-side `TCPPolicyOwner`
contract. Live policy replacement first drains raw capture workers, then joins
old framing, parser callbacks and SIP sink workers while the source concurrently
consumes and flushes their accepted injections under the old policy. Only after
those owners and the downstream processor barrier finish may the application
policy publish. New native framing cannot complete a message from bytes retained
by the previous reconstruction generation. The stable source adapter, registry,
call lifetimes and proof-aware handler selection store remain owned by the
capture lifetime. Surviving proofs are revalidated rather than cleared; changed
or removed predicates cannot resurrect inherited selection, and an independent
direct match remains available.

Source cancellation also cancels the policy-boundary context even when its
management caller remains live. Stop aborts native parser/sink ownership before
waiting for a policy boundary; final Start cleanup joins that ownership and raw
workers before closing Batches. Stopping cannot apply a queued policy or reopen
native routing afterward. Pre-start Stop retains the previous behavior and does
not permanently abort an assembler before a source lifetime exists. Deferred
context cancellation captures the exact parser generation's cancel function,
so an old scheduled callback cannot cancel a replacement. Finite accepted-prefix
EOF processing and terminal AfterProcess handshakes remain qualified.

This adds Go lifecycle boundaries without changing packet/event APIs, durable
formats, default limits or delivery guarantees. Existing LocalTarget revision
updates may still invoke a raw capture boundary: this increment preserves call
and selecting-predicate lifetimes, but does not introduce a metadata-only policy
publication path or promise that incomplete framing survives a capture restart.
Direct retained references to a reused tap handler have no new generation-token
API; actual native parser and sink callbacks are joined before reuse. Broad
asynchronous provenance, atomic policy rollback and shutdown coordination remain
open.

Normal and race checks cover authorized-callback/Close barriers, retired policy
immutability, release-hook lock reentry, repeated close and direct capture
consumer retirement. Actual tap routing covers a blocked old parser, a full
accepted injection backlog, partial framing replacement, stable call lifetime,
equivalent selection renewal, withdrawn/replaced proof rejection and continued
replacement output. Source integration checks processor-barrier ordering,
concurrent Stop with an independent caller context, legitimate buffered output
before terminal EOF, pre-start Stop compatibility and source abort while the
outer runtime stays live. Generation cancellation tests hold the replacement
boundary while the old parent's cancellation runs. The buffered-stop fixture was
corrected to drain an accepted prefix rather than assume a closed channel is
empty; no production output was discarded to satisfy that assertion.

Operator guidance and all configured translations are updated.
`make manual-check manual` passes 47 regression checks and 6249 current messages
per catalog. The changed tap and operations paragraphs were rendered and
reviewed in English, Catalan and German. No broad parent checklist item is closed
by this increment.

Required verification passes on the final implementation: `make test` (all-tag
and LI suites), `make build-matrix` (supported non-CUDA role/LI binaries,
test-package compilation and vet), and `make verify-no-li`. Full affected hunter,
forwarding, connection, tap, source and VoIP race suites pass together. Required
make invocations use an explicit
`GOFLAGS=-overlay=/tmp/lippycat-boundary-verify/overlay.json` make argument; all
Go checks use the committed event API and neither existing event draft is
included. CUDA link builds, privileged live capture and native Windows were not
run and are not claimed. Owned verification artifacts are cleaned after terminal
checks; the full implementation plan remains active.

### Explicit policy initialization and equivalent local publication

Configured empty-policy `allow` no longer authorizes fresh observations before
a complete authoritative policy is installed. The application matcher records
initialization independently from the selecting-rule set; raw scalar/batch
matching, admission, selection proofs, DNS/HTTP events and HTTP/mail original
snapshots share that distinction. Capture-only BPF remains a restriction rather
than a selecting identity. An HTTP-only or other protocol's selecting policy
cannot turn an unrelated packet/message into unrestricted selection. Snapshots
captured while policy was absent remain unauthorized after an empty policy is
later accepted.

Ordinary hunter registration or an initial subscription snapshot explicitly
initializes empty state. Incremental updates before the first complete snapshot
are rejected. Initial application validation runs before capture mutation, and
the matcher publishes only after initial capture installation succeeds. Failed
first installation preserves absence, including late updater attachment; cached
verified shared policy can replay a successfully installed empty state. Existing
independent signed-authority and LI admission gates remain applicable.

Tap publishes its complete local store, including empty state, before capture
for ordinary or explicitly local startup. Shared wait stages desired filters
without publishing matchers or initialization; the first verified namespace
replacement merges current independent local filters under the ordinary mutation
lock. Persisted local selectors survive operator edits/removals racing the first
shared snapshot. Cached verified startup initializes before finite capture.
For a locally signing LI owner, verified snapshot installation publishes its
current local task/operator store rather than importing cached task selectors.
Real protected-owner and ADMF tests cover empty wait/cached finite startup,
allow/deny behavior and active-task/operator preservation. Missing or invalid
first snapshots remain uninitialized; empty fallback cannot supply a missing
signed LI capture proof or reconcile the live task owner.

Equivalent local revision/description updates use a checked matcher publication
under processor policy ownership, preserving the finite cursor, analysis owners,
producer session and selecting-proof lifetime. The receiver requires the exact
pending target-owned proposal and independently reprojects eligibility before
publishing. Failed publication retains the previous committed candidate. Actual
predicate, scope, group, task-generation, distribution or effective BPF changes
retain the full policy boundary; started finite-source semantic replacement
remains rejected. Compound RADIUS criterion revisions refresh current references
without changing selecting-predicate lifetime; old revision-bound references
remain stale.

Compatibility: fresh disconnected production requires an already established
policy, even with configured `allow`; accepted retained reliable records remain
replayable independently of fresh-observation initialization. The reliable
offline-production fixture now explicitly establishes its previously confirmed
empty policy. No wire schema, durable format, dependency, resource default or
delivery guarantee changes. The internal local application-updater contract now
requires checked publication errors rather than an unchecked fallback.

The separately authorized DNS notice test correction waits for the producing
runtime's action-admission barrier before flushing commands and reading their
output. Receiving the asynchronously published notice alone did not establish
that barrier. All DNS notice tests pass 30 ordinary and 10 race-enabled repeats;
production notice ordering is unchanged.

The separately authorized RADIUS parity assertion now compares the original
nanosecond timestamp with ordinary PCAP output. Its previous microsecond
truncation contradicted the existing nanosecond writer; packet bytes, link type
and timestamp preservation remain checked for both tap and hunter delivery.

Operator guidance and Catalan/German catalogs describe initialization and
equivalent renewal. Manual validation passes 47 checks, 6253 current messages
per catalog, all editions and rendered review of the affected paragraphs.
Normalization, comprehensive atomic rollback and the remaining broader policy
integration/retention verification tasks remain open. This increment closes the
explicit absence-versus-empty requirement above; the full plan remains active.

Verification passes: `make test`, `make build-matrix` and `make verify-no-li`,
the full affected hunter/filtering/processor/tap/VoIP race suites, and the full
processor suite with `all,li` and the race detector. Dedicated tests include
`TestOrdinaryHunterEmptyRegistrationInitializesAllowPolicy`,
`TestInitialPolicyPreflightRejectsApplicationCandidateBeforeCaptureMutation`,
`TestLocalStartupPublishesAuthoritativeEmptyBeforeFiniteCapture`,
`TestFiniteTapMetadataRenewalPreservesCursorAndAnalysisOwners`,
`TestLILocalFiniteStartupPublishesEmptyWaitAndCachedPolicy` and
`TestLILocalVerifiedPublicationPreservesCurrentTaskAndOrdinarySelectors`.
All authoritative Go checks use the committed event API overlay; neither
existing event API draft is included. Required make checks pass the overlay
through an explicit `GOFLAGS` make argument. CUDA link builds, privileged live
capture and native Windows execution were not run. Task-owned temporary
verification artifacts are removed after terminal checks.

### Shared selector normalization and checked native patterns

Whole-field glob matching now uses one ASCII byte comparison contract and
correctly retries a repeated final segment after multiple stars. `GlobMatcher`'s
exact index uses the same folding, so it cannot introduce Unicode aliases that
the scalar matcher rejects. Reference-model tests cover 3751 short pattern/value
pairs plus explicit repeated-tail and non-ASCII cases. Only `*` is special in
this dialect; backslash and `?` remain literal bytes. DNS/SNI consumers share
one helper that removes exactly one terminal root dot from pattern and observed
name, rejects unavailable names, and preserves whole-field semantics.

SIP identities retain contains/edge matching and the `\*` literal-star escape.
Unknown/unfinished escapes, interior unescaped stars, blank patterns, control
bytes and invalid UTF-8 are rejected. Parsing no longer substitutes a reserved
NUL byte. Native sniff/tap SIP setup propagates checked validation failures.
Sparse, dense, multimode and buffered matching fold ASCII only, preserving
non-ASCII byte identities. Explicit prepared empty patterns from a valid `*`
selector match once across algorithms, including the all-empty-input case;
they cannot become per-byte duplicates. Named SIMD runtime tests cover those
cases. The CUDA export/kernel/wrapper preserves the same representation and
bounded result capacity without indexing an empty host buffer; CUDA runtime
execution remains unverified.

Phone configuration is validated before punctuation or URI metadata is removed.
The checked canonicalizer handles numeric `tel:`/`sip:`/`sips:` forms, URI
parameter/query suffixes, a leading plus, one international prefix and supported
presentation punctuation. Parameter digits never join the selected number.
Malformed text and prefixes that leave an empty or repeatedly prefixed number
are rejected; valid canonical results are idempotent across the store, shared
compiler and application matcher. The compatibility normalizer preserves invalid
input rather than turning it into an empty selecting pattern.

Phone wildcards match normalized nonempty observed numbers through a separate
CPU matcher and named GPU automaton. Raw SIP-user predicates remain isolated:
`49*` as a phone selector matches a `+49...` number, while the same raw SIP-user
prefix does not. Plain numeric phone selectors retain the established optimized
suffix matcher and its existing minimum length. Explicit `*digits*` retains
contains semantics rather than accidentally becoming a plain suffix predicate;
phone `*` cannot select an alphabetic-only identity, unrelated packet or media.
Actual CPU/SIMD tests compare single/ID/proof/batch results across formatted
observations and preserve both exact/wildcard matcher state and proofs on invalid
replacement. GPU batch fallback also evaluates optimized exact-phone selectors
when another GPU automaton is active.

SIP URI extraction strips lower/upper/mixed-case `sip:` and `sips:` prefixes
before matching without modifying the remaining identity bytes. HTTP matcher
helpers reuse the completed-message canonical authority/origin-path views,
including conflicting-authority rejection, numeric ports and equivalent IPv6
forms. Managed URL case sensitivity and native local URL folding remain distinct.
Email wildcard matching cannot select an unavailable address/subject. JA3/JA3S
retain hexadecimal folding; JA4 remains exact and case-sensitive. Compound RADIUS
criteria remain independent conjunctions within ordinary selector OR composition.

Native HTTP/email/DNS/TLS command and capture/replay frontdoors validate resolved
selectors before opening capture or output. HTTP singular flags and plural file
lists now resolve together, rather than dropping the singular selector. Pattern
files reject invalid control/encoding entries without returning a partial set;
fingerprint files likewise reject an invalid alternative instead of silently
removing it. HTTP/email status-code and other unrelated configuration behavior
is unchanged. Legacy no-error content-filter constructors remain available;
active frontdoors perform checked validation before calling them.

Compatibility: formerly tolerated malformed SIP/phone configuration now fails
validation rather than acquiring a different selecting meaning. Non-ASCII case
variants no longer alias through Unicode folding; exact non-ASCII bytes remain
usable where the protocol field permits them. Numeric wildcard selection now
honors the existing documented international-format equivalence. No wire schema,
durable format, dependency, resource default or delivery guarantee changes.

HTTP authority and URL-pattern parsers now live in the shared filtering layer;
the existing HTTP APIs delegate to them. Central managed validation therefore
rejects invalid syntax before revision advancement, owner validation, persistence
or subscriber publication. A real store/subscription regression proves rejected
candidates leave durable bytes and effective policy unchanged, and a subsequent
valid candidate still publishes its exact original pattern bytes. Valid signed
policy bytes are not rewritten. Previously tolerated invalid stored HTTP rules
now fail closed during loading/verification. Hostname patterns carrying a valid
numeric port follow the same canonical host behavior as observed authorities,
rather than being accepted by preflight but rejected by matching. Existing
canonicalization, URL-case and allocation regressions remain applicable.

The manual appendix separates SIP and whole-field glob dialects and documents
normalization and rejection behavior in every configured language. This closes
the normalization and invalid-pattern requirements above. Comprehensive atomic
candidate rollback and tap's existing local protocol-content-filter application
gap in phase 10 remain open. Capture-expression compilation still belongs to
the separate open BPF publication requirement; this increment does not claim
that malformed BPF is compiled before every hunter activation/replacement.
Buffered linear result-offset conventions are unchanged; match-set parity does
not claim to redesign those offsets.

Final verification passes: `make test`, `make build-matrix`,
`make verify-no-li`, the complete affected shared matcher/backend/protocol,
hunter, processor-filtering, VoIP and command race suites, and the complete
`all,li` processor race suite. Central durable publication is covered by
`TestManagedHTTPValidationPrecedesPersistenceAndPublication`; normalized phone
and raw SIP isolation by
`TestPhoneObservedFormattingParityKeepsRawSIPUserSeparate`; explicit wildcard
algorithm parity by `TestPhoneWildcardMatchesAcrossCPUAlgorithms`. Native
invalid-configuration replay tests verify rejection before output creation.
`make manual-check manual` passes with 6260 current translated messages per
catalog and rendered paragraph/code review in English, Catalan and German.
All authoritative Go checks use the committed event API overlay, passed to
required make commands as an explicit `GOFLAGS` make argument. Neither existing
event API draft is included. CUDA runtime/link qualification, privileged live
capture and native Windows execution were not performed. Task-owned temporary
verification artifacts are cleaned after terminal checks; the full plan remains
active.

### Capture-expression preflight before policy publication

Managed BPF definitions now receive shared compiler validation, and hunter
policy candidates additionally validate the complete expression built from
local restrictions, applicable remote rules, RADIUS branches and transport
exclusions. Ordinary initial, registration, snapshot and incremental candidates
run this check before application, coordinator or manager publication. Applicable
shared, cached and signed capture policies run it before installation; new signed
revisions are checked before durable acceptance or lease renewal. A failed initial
candidate leaves authority absent, and a rejected replacement preserves policy,
pending state and the durable watermark so the same corrected revision can retry.
Verified LI withdrawal remains effective without compiling unusable replacement
rules: it persists the revocation and quiesces prior capture.

`capture_preflight_test.go` covers ordinary empty/initial/replacement/deletion,
shared durable bytes and pending state, cached initialization, signed selection
grants and LI lease preservation. Its source-exclusion regression confirms that
a failing capture validator cannot prevent verified revocation. The real capture
manager integration checks composed expressions and file link framing before
application publication; offline preflight reads headers without consuming packet
records. Existing processor targeting fixtures now use valid `net` BPF and assert
successful setup instead of ignoring rejected updates.

The BPF publication and comprehensive atomic rollback requirements remain open.
Live netmask/name-resolution context failures are deferred to actual backend
installation for compatibility. These candidates are indeterminate: a context
error can mask malformed trailing syntax and is not compiler proof of validity.
Offline validation remains strict, but initial-header inspection cannot preflight
later PCAPNG interfaces. Actual source installation remains authoritative, and
these checks do not establish atomic application/capture rollback.

Focused verification passes: the complete hunter/filtering and
processor/filtering suites, and the new policy-manager regression group under
the race detector. `make manual-check manual` passes with 6262/6262 current
messages translated in both catalogs; the changed paragraphs were reviewed in
the rendered English, Catalan and German editions. Task-owned temporary test
artifacts are cleaned after terminal checks.

Final qualification passes: `make test`, `make build-matrix`,
`make verify-no-li`, the complete affected BPF/filtering/capture/hunter/source
race suites and the complete `all,li` processor race suite. Go qualification uses
the committed event API overlay, supplied as an explicit `GOFLAGS` make argument;
neither existing event API draft is included. Privileged live capture, CUDA
runtime/link qualification and native Windows execution were not performed.

### Named-device compiler context before policy publication

Ordinary hunter and tap live preflight now compile with each configured device's
IPv4 netmask lookup and the local resolver, using dead compiler handles rather
than opening receiving handles. A reported missing netmask or unresolved name is
rejected before application/producer mutation; the existing hunter candidate and
shared-policy ordering also keeps such a rejection before pending publication
or durable signed-policy acceptance. A malformed suffix after `ip broadcast`
can now be reached when the device supplies the required mask. Lookup failure
still uses the unknown-mask sentinel: mask-independent expressions remain valid,
and no substitute mask is invented. Injected providers are not enumerated during
validation, and configurations without device names retain provisional context
deferral; source activation still requires actual sources.

The shared vendored live/dead compilation path also corrects successful netmask
lookup from network byte order to the host byte order expected by compilation.
The contracts are explicit in the primary
[`pcap_lookupnet` documentation](https://www.tcpdump.org/manpages/pcap_lookupnet.3pcap.html)
and [`pcap_compile` documentation](https://www.tcpdump.org/manpages/pcap_compile.3pcap.html).
This fixes directed IPv4 broadcast matching on affected hosts while preserving
the unknown-mask fallback. Deterministic `/0`, `/8`, `/16`, `/24`, `/25` and `/32`
conversion cases cover the boundary. A host test compiles with a real device's
retrievable mask and executes synthetic frames, selecting its directed broadcast
and rejecting unicast without activating live capture. Portable parity,
missing-device fallback and invalid-link tests also cover the new compiler API.

The BPF publication and atomic rollback requirements remain open. Libpcap
explicitly distinguishes live-only extensions from dead/savefile compilation
in its [`pcap_compile` documentation](https://www.tcpdump.org/manpages/pcap_compile.3pcap.html).
Reported live-only requirements remain indeterminate until actual live
installation, including on named devices. Such an early diagnostic can mask
later syntax errors. Named-device callers still reject reported resolver/netmask
failures, including when combined with a live-only requirement. Unknown actual
link types still use a provisional catalog, custom providers retain context
deferral, later PCAPNG interfaces remain outside initial-header inspection, and
preflight does not establish kernel installation success or comprehensive
application/capture rollback. Old readers still join before replacement kernel
filters are installed.

Hunter and tap operator guidance now distinguishes these cases in both READMEs
and all manual editions. `make manual-check manual` passes after the final
wording, with 6263/6263 current messages translated per catalog and rendered
hunt/tap paragraph review in English, Catalan and German. No plan row is marked
complete by this bounded increment.

Final qualification passes: `make test`, `make build-matrix`,
`make verify-no-li`, the affected BPF/filtering/capture/hunter/source race suites,
the complete `all,li` processor race suite, and the vendored device-compiler and
netmask conversion regressions under the race detector. The host compiler test
executes synthetic frames using a real device mask without opening live capture.
The new asynchronous queue assertion waits for the existing buffer merger before
checking retained observations. Go checks use the committed event API overlay,
with explicit `GOFLAGS` make arguments; existing event API drafts are excluded.
Privileged live capture, CUDA runtime/link qualification and native Windows
execution were not performed. Task-owned verification artifacts are cleaned
after terminal checks, and implementation of the remaining plan stays active.


### Detached application policy and active-source compilation

Application policy replacement now has explicit detached preparation, one-shot
commit and idempotent close ownership. CPU matchers and an independently owned
accelerator generation are built without changing active matcher tables,
selection lifetimes, admission maps or named GPU automatons. A baseline check
rejects stale candidates before the manager boundary; commit also checks that
baseline. Successful publication preserves continuous predicate lifetimes and
updates current metadata references, including nested RADIUS revisions. Aborted
or stale candidates cannot authorize retained observations. Close releases
candidate or retired resources without undoing successful publication, and
cleanup errors remain visible.

Hunter ordinary and signed policy installation prepare the application candidate
before entering producer coordination or accepting an applicable signed revision
durably. The exact prepared candidate is consumed at the existing application
publication point rather than rebuilding its matchers there. Registration/shared
snapshot staging validates and closes its candidate; the actual pending apply
prepares afresh, avoiding GPU-resource retention or a stale baseline across an
unbounded reconnect wait. Unchanged policies, already-ready signed duplicates,
coordinator refusal and preparation failures close unused candidates. Legacy
updaters keep their checked validation/update compatibility path; an explicit
error from a prepared updater cannot fall back around that rejection. Verified
LI withdrawal continues to persist and revoke authority without requiring an
installable replacement matcher.

Independent admission selectors now participate through a checked all-domain
proposal. Preparation does not change desired sets, status, backend maps,
timers or owners. Admission commit precedes application matcher publication. If
backend publication fails, compensation restores the previous desired selector
sets in every domain and attempts reconciliation; failures or uncertainty in
kernel restoration remain reported. Thus a failed admission commit preserves the
previous application policy and proofs, and subsequent reconciliation requests
the previous selectors rather than silently retrying a rejected new policy.
Hunter and tap admission owners use this participant instead of relying on a
legacy observer that logs errors after application publication. Endpoint/call
ownership remains independent of selector proposal baselines.

A running live hunter generation also exposes a revocable compiler capability
owned by capture. Composed BPF is compiled against each existing source handle's
actual framing, snaplen and device context without opening new receiving handles,
reading records, replacing filters or changing capture identity. Results are
detached per-source programs; partial results are not returned. A missing,
expired or replaced active capability rejects validation rather than falling
back. Compilation is serialized with handle reads and close; cancellation is
checked before and after native work, without introducing an interruptibility or
latency guarantee. Before activation or after complete generation shutdown,
configured-device/provisional validation and its live-only/custom-provider
uncertainty remain. Offline header preflight remains unchanged.

Regression coverage includes detached preparation/abort/stale commit,
independent accelerator ownership, unchanged selecting proofs on admission
failure, all-domain compensation and previous-request reconciliation after
partial backend failure, signed durable ordering and revocation bypass,
pending/duplicate cleanup, and committed cleanup errors preserving publication.
`TestRealAdmissionParticipantRejectsWithoutRevokingApplicationProof` combines the
real application filter and admission controller with injected backend write and
restoration failures. Active compiler tests use real file-backed libpcap handles
through an injected provider: they cover actual framing versus provisional
acceptance, expired leases, unchanged queues/epoch/installed filter, detached
instructions, caller failure and generation cleanup. They do not qualify
privileged live capture or every live-only extension.

The complete atomic publication and BPF installation requirements remain open.
Manager application commit still precedes capture restart on the existing
replacement path. A later capture failure can therefore change selecting
lifetimes during restoration; this increment does not fix that lifetime gap or
provide full source/producer recovery. Tap desired-store persistence and signed
State acceptance retain their existing commitment order. Full capture
installation, producer/session transitions, durable publication and rollback need
a coordinated transaction with explicit committed/uncertain outcomes; admission
compensation alone is not that transaction. No whole plan row is newly proven:
progress remains 141/291 checked, with 150 unchecked.

Operator guidance distinguishes running-source compilation from startup
fallback and documents checked admission failure/compensation limits in the
hunter/tap READMEs, eBPF guide and translated manual. `make manual-check manual`
passes after the final wording, with 6266/6266 current messages translated in each
catalog; changed hunt, tap and VoIP paragraphs were reviewed in all three
rendered editions. Broad Go qualification is recorded separately after required
checks finish. Task-owned documentation verification artifacts are cleaned.


The compiler capability distinguishes explicit offline sources from live handles.
Offline files and injected PCAP pipes compile independently on dead handles using
their confirmed actual native DLT and snaplen, without borrowing a device mask
or acquiring a cursor mutex that may be blocked waiting for another record.
Lease checks and per-source closure markers still reject stale compilation.
`TestOfflineCompilerAllowsControlBeforeFirstPipeRecord` withholds the first
record until control compilation completes; the existing remote diagnostic and
learned-rule synchronization regression retains its first-record barrier and
deadline. This removes the introduced registration deadlock without weakening
that control/data dependency or asserting a new compilation-time guarantee.
Live sources continue to compile through their synchronized existing handles.

EOF retirement also distinguishes a native handle entering cleanup from all
native and attachment resources having joined. The compiler exposes
`AllSourcesRetiring`, `AllSourcesJoined` and `WaitForSourcesJoined(ctx)` backed by
per-source completion events. If every source is retiring, validation waits for
those actual cleanup events using the existing capture-join cancellation bound,
then permits ordinary preflight after all physical resources join. It does not
use a polling delay or treat explicit lease revocation as physical retirement.
Packet timestamps, empty reads and packet-clock expiry do not establish retirement.
A revoked compiler with any active source still rejects; a partially retired
source set cannot trigger inactive-source fallback. Generation result callbacks
and bookkeeping may finish later, and restart still joins complete generation
completion before opening replacement handles. Retirement regressions hold
attachment cleanup open and separately hold final generation completion, proving
both boundaries. This does not make live native compilation or read-lock waits
interruptible and does not complete capture installation rollback.

Admission participant installation and checked policy-update routing also share
the admission ordering lock, so a concurrent setter cannot install a participant
between route selection and an unchecked publication. The targeted
`TestAdmissionPreparerInstallationCannotRacePastCheckedPublication` exercises
250 concurrent orderings under the race detector alongside the admission-failure
proof-preservation regression. These are correctness regressions, not a new
performance acceptance target. No complete plan row is newly closed; the count
remains 141/291 checked and 150 unchecked.

Final qualification passes: `make test`, `make build-matrix` and
`make verify-no-li`, including normal/LI tests, nine non-CUDA binaries, partition
tests/vets and LI exclusion. The complete affected race suites, complete
`all,li` processor race suite and vendored compiler race regressions also pass.
The unchanged EOF cleanup-window regression passes 100 repeated normal/race
runs. The PCAP-pipe fixture now owns its capture context explicitly so automatic
test-context cancellation cannot race its held writer during cleanup; its final
normal/race repetitions also pass 100 runs. No production changes follow final
race qualification. Go gates use the committed event API overlay through an
explicit `GOFLAGS` make argument; the existing event API drafts remain excluded.
Privileged live capture, CUDA runtime/link qualification and native Windows
execution were not performed. The manual validation and rendered reviews above
remain current; temporary verification artifacts owned by this task are cleaned.


### Consumer-acknowledged capture drain and shared readiness

The hunter event boundary now uses `PacketBuffer.Drain(ctx)` after quiescing its
capture producers instead of sampling an apparently empty output queue. The
request shares the admission ordering gate and existing merger: it places a
control marker after previously accepted regular/SIP input, any packet already
in flight through the merger, and the preceding merged FIFO output. Completion
requires acknowledgement by the actual consumer after its preceding synchronous
work returns. Admission is released after marker insertion, so subsequent input
stays behind that marker without holding admission throughout the consumer wait.
Event and raw forwarding consumers recognize control markers before packet
analysis, selection, transport or packet/loss accounting. Copied or late marker
acknowledgements are idempotent. No extra control queue, detached worker or
queue-occupancy completion heuristic is introduced.

Cancellation releases admission and ends the caller's wait without interrupting
the accepted packet already being processed. Input closure and buffer shutdown
also release a waiting drain; `CloseInputs` does not wait for an acknowledgement
that could depend on observing closed input. Closed inputs report closure rather
than successful consumption. Tests cover both lanes, merger/output ordering,
consumer acknowledgement, continued admission after marker placement,
cancellation before merger progress, late acknowledgement and input closure.
Hunter event tests hold real synchronous consumer work open to demonstrate that
an empty-looking queue cannot complete the boundary; markers bypass the analysis
lock and do not become rejected packet products. Raw forwarding has equivalent
consumer acknowledgement coverage.

Shared-policy packet admission now reads an atomically published status instead
of reentering the signed state's ordering mutex. `State.Accept` retains its
serialized validation, persistence, snapshot and callback ordering, but blocks
admission for its entire held operation, including first acceptance with explicit
local startup. Every exit republishes status from the authoritative state:
rejected/noncommitted candidates restore prior readiness when the owner remains
healthy; durable but unreconciled, uncertain, encrypted usage-fault, closed and
cached-unreconciled states remain blocked. Successful reconciliation publishes
readiness. Successful opening explicitly distinguishes an uninitialized local
owner; the zero or unpublished state is blocked even for local fallback.
Existing blocking `Ready` and `Snapshot` behavior remains unchanged.

This breaks the actual tap lock cycle where a held acceptance callback waits for
a local processor drain marker while that marker's consumer waits for
`State.Ready` to acquire the same mutex. `processBatch` can now take its
fail-closed exit and execute its existing `AfterProcess` completion without
waiting for acceptance to unlock. The regression uses that actual processor
callback inside a held replacement acceptance for both local and wait startup;
it does not equate a gated batch with successful packet analysis. A temporary
overlay restoring the former readiness reads reproduces the lock cycle in both
modes at the unchanged callback cancellation bound and joins the consumer after
failure. Private/encrypted lifecycle tests cover first acceptance, rejected
precommit candidates, committed installation failure, same-revision recovery,
cached reopening and close; focused race checks pass.

These boundaries prove synchronous consumer work only. Detached TCP/parser work,
event dispatch, producer/session retirement and durable policy publication still
need a coordinated transaction. The separate capture-preparation investigation
also confirms that final native activation remains fallible and that authority
for precommit queued bytes requires verified source closure and drainage. A
reader gate alone does not establish that property. Full capture-install
recovery, uninterrupted selection lifetime restoration and coordinated durable
rollback remain open. No complete plan row is newly proven: progress remains
141/291 checked and 150 unchecked. No manual changes are needed for this internal
ordering increment.

Final qualification passes: `make test`, `make build-matrix` and
`make verify-no-li`, including all/LI suites, nine non-CUDA binaries, partition
tests/vets and LI exclusion. Complete affected capture, shared-policy, hunter,
processor, source and command race suites pass, as does the complete `all,li`
processor race suite. Packet-buffer drain passes 100 repeated race runs; focused
consumer and existing boundary regressions also pass. The old readiness negative
control reproduces the original shared drain lock cycle. Required Go gates use
the committed event API overlay through an explicit `GOFLAGS` make argument;
existing event API drafts remain excluded. Privileged live capture, CUDA
runtime/link qualification and native Windows execution were not performed.
Task-owned temporary verification files are cleaned; the remaining plan stays
active.

### Prepared tap application candidates and explicit publication outcomes

Tap's `LocalTarget` now constructs the complete detached replacement application
policy before calling its producer/drain coordinator. The optional prepared
coordinator and equivalent-metadata publisher carry that exact target-owned
candidate to the existing application publication callback. Baseline validation,
full policy ownership and one-shot consumption are checked; construction errors
from a real preparer never fall back to unchecked rebuilding. Candidates close
on preparation, validation, coordinator rejection, metadata, commit and cleanup
paths. Legacy checked updaters remain a compatibility path only when no native
preparer exists. Preparation does not retain compiled GPU resources across an
indefinite pending wait.

`PolicyPublicationError` identifies application/manager publication followed by a
later installation, continuation or cleanup failure. Tap retains its published
application and target definitions on that outcome, keeps the last confirmed BPF
cache unchanged, and raises an atomic pending flag. Processor packet admission
reads this flag without acquiring target locks, so it cannot recreate the shared
acceptance/drain lock cycle. An identical-policy retry bypasses deduplication and
repairs source installation; a real application-filter proof regression verifies
that this retry preserves the already-published selection lifetime. Durable
mutation wrappers retain the publication outcome through sanitized error
unwrapping. This outcome is not a durable storage receipt and does not imply
rollback for arbitrary legacy callback errors.

Focused normal and race coverage includes full replacement construction failure
before coordinator/source mutation, initial absence preservation, exact token
consumption and cleanup, equivalent metadata ownership, stale baselines, native
preparer/legacy coordinator mismatch, published cleanup/continuation failures,
last-confirmed-BPF retention, pending admission and same-policy proof continuity.
The real tap/processor fixture exercises the actual application filter, local
source and coordinator. A separate managed-mutation regression explicitly proves
the remaining store-first outcome: desired filter storage can be committed even
when application preparation rejects the candidate. The complete local filtering
race suite and the focused processor publication/mutation race tests pass.

When an initialized live hunter policy change requires capture replacement, the
hunter joins old sources before publication and opens replacement receivers
afterward. Matcher-only hot reload keeps capture unchanged. A post-publication fault
retains new application/manager authority and blocks admission; its running owner
fails closed. Reconciliation of an identical policy preserves the published
application lifetimes. Signed desired revision acceptance still precedes source
installation, so even a failure before application publication can leave durable
desired policy committed but not ready. A valid same-revision installation retry
does not renew its authorization deadline or bypass revocation, expiry or storage
faults. An LI-owned hunter restart still requires a fresh authority revision. These narrower transitions do not establish complete initial ordinary
startup, cross-store, producer/session or tap capture-install rollback.

Default best-effort hunters now register the policy coordinator as well as the
reliable and event modes. When no persistent producer exists, the coordinator
pins the actual connection-owned forwarder through the complete boundary. The
forwarding factory configuration snapshot, construction, nil-route fallback and
retirement share that ownership guard, so an old callback cannot act on a
successor connection. Connection setup starts the packet consumer before pending
policy application so it can acknowledge the old-policy buffer drain. Network
sender admission is released only after pending policy succeeds; rejection or
generation cancellation joins the early consumer without sending retained work.

`TestNewBestEffortHunterStagesReconnectPolicyForCoordinator` covers real default
construction and changed reconnect policy staging without a persistent spool.
`TestBestEffortHunterPolicyUsesCurrentConnectionProducer` exercises a real
started hunter and gRPC route, proving that a published failure cancels the
hunter and fences its actual connection producer. Connection tests cover drain
acknowledgement with sender admission still blocked, failed/canceled setup,
factory/nil-route serialization and primary-to-backup replacement while an old
boundary callback is pinned. The final narrow connection and hunter race tests
pass. This extends the initialized live replacement boundary to the ordinary
best-effort production path; it does not complete initial startup or the broader
producer, cross-store and tap capture rollback transaction.

The comprehensive atomic-publication requirement remains open. No whole plan row
is newly qualified: progress remains 141/291 checked and 150 unchecked. Final
qualification, repeated after default best-effort integration, passes
`make test`, `make build-matrix` and `make verify-no-li`: all/LI suites, nine
non-CUDA binary partitions with tests/vets, and LI exclusion. Complete affected
capture, filtering, shared-policy, hunter/connection, processor, source and command
race suites pass. The complete `all,li` processor, hunter and hunter-filtering
race suites also pass. Manual checks, all-language builds and rendered hunt/tap
paragraph review pass after the final authority-restart clarification. Required
Go gates use the committed event API overlay through an explicit `GOFLAGS` make
argument; existing event API drafts remain excluded. Privileged live capture,
CUDA runtime/link qualification and native Windows execution are not claimed.
Task-owned temporary verification files are cleaned.

### Initial policy publication before consumer ownership

Initial ordinary and signed hunter policies now distinguish a queue with an
existing raw consumer from a queue whose output has never been exposed. An
existing producer acknowledges the exact old-policy drain before its publication
lock is acquired. Without a consumer, the capture owner reserves exclusive output
ownership before stopping sources, joins the old readers, and discards through
its own identified merger marker. Both input lanes, queued output and in-flight
merger output precede that marker. Unrelated control markers are acknowledged
without completing the discard. Cancellation joins the temporary drain helper;
there is no empty-queue sampling or competing consumer.

The startup reservation rejects an already-exposed output before source mutation.
It remains held through application publication and is released before replacement
native receivers open. Full capture validation and finite-source rejection still
precede mutation. Publication failures retain the existing explicit outcome:
rejected application construction does not initialize an absent policy, while
failure after publication retains the new authority and blocks admission. Signed
durable desired acceptance remains separate from application publication.

The hunter pins either its persistent raw producer or the current connection's
actual producer, including packet fallback from configured event mode. Before an
event analyzer exists, initial publication preserves the runtime, dispatcher,
forwarder and durable producer session instead of waiting on an absent consumer
or rotating retained historical custody. This also covers a changed first remote
policy when cached authority has already initialized the application. Once event
analysis starts, subsequent changes use the existing drain, flush, custody and
session-rotation boundary.

Focused coverage includes saturated lanes/output, incidental markers, exclusive
first-consumer ownership, cancellation while marker admission is blocked, native
source join/publication/reopen ordering, validation and active-file refusal,
ordinary/signed callback selection, postpublication failure, and initialized
startup authority before event consumption. Event fixtures retain reliable
session identity, sequence high-water marks and original pending batches across
successful publication, rejected commit and corrected retry; malformed candidates
preserve the active capture epoch. Tap coverage verifies application readiness
before its first source opens and no source opening on preparation rejection.

The comprehensive atomic-publication and cross-store requirements remain open.
No complete plan row is newly established by this narrower startup increment;
progress remains 141/291 checked and 150 unchecked. No manual behavior or command
interface changes are introduced by these internal ordering fixes.

Final qualification passes: `make test`, `make build-matrix` and
`make verify-no-li`, including all/LI suites, nine non-CUDA binary partitions,
package vet checks and LI exclusion. Complete affected hunter, capture, source
and filtering race suites pass; the complete `all,li` processor, hunter and
hunter-filtering race suites also pass. Exact discard/source tests pass 100
repeated normal and race runs; retained-event/tap and diagnostic-output fixtures
pass 20 repeated race runs. Existing active-session replay/custody assertions
remain unchanged. Required Go gates use the committed event API overlay through
an explicit `GOFLAGS` make argument; existing event API drafts remain excluded.
Privileged live capture, CUDA runtime/link qualification and native Windows
execution are not claimed. Task-owned temporary verification files are cleaned.


### Capture restriction composition and rejected initial source configuration

Hunter application-level RADIUS selectors no longer add an OR branch around
local BPF, the effective remote BPF family or processor transport exclusions.
Multiple enabled remote BPF expressions retain their ordered OR family; that
family remains conjunctive with local capture restrictions. Unrestricted capture
already admits RADIUS. Restricted deployments must explicitly include both
request/response directions and every required service port; enabling a selector
cannot override those restrictions. This supersedes the earlier implicit RADIUS
widening behavior described in the SMTP continuity increment.

Tap uses the same separation. Explicit remote BPF branches are ORed with each
other and intersected with local capture restrictions. IP capture hints are a
separate optional narrowing for an all-IP application policy, never an alternate
OR branch around explicit BPF. A mixed IP/SIP/RADIUS/other application policy
retains observations for every selecting family rather than narrowing capture to
the IP selectors alone. Userspace IP matching still supplies direct IDs and
lifetime evidence. Compiled-packet regressions using the real application matcher
verify independent local and remote rejection, both remote OR branches, SIP
selection outside the IP hints, RADIUS non-bypass, and no BPF identity authority.
Hunter tests also verify bidirectional explicit RADIUS allowance and processor
transport exclusion.

Initial live and finite tap source boundaries now retain their previous BPF
configuration while the application callback runs. Rejection leaves that source
configuration unchanged; a subsequent Start therefore cannot activate a rejected
filter. Successful publication and explicit published failures retain the new
configuration without pretending to roll back application authority. Finite
learned-rule unrestricted-base state follows the same outcome. Native-provider
coverage starts capture after rejecting a UDP candidate and verifies that the
previous TCP restriction still selects the original frame.

The complete prepublication validation and atomic-publication rows remain open:
unknown/injected live-source expressions can still require actual source/compiler
context, and running event/native participant preparation is not a complete
transaction. Existing reported fail-closed native installation behavior is
preserved. This increment does not replace those requirements with a narrower
completion claim. Progress remains 141/291 checked and 150 unchecked.

Final qualification passes `make test`, `make build-matrix` and
`make verify-no-li`, including all/LI suites, supported non-CUDA binary/package
partitions, vet checks and LI exclusion. Complete affected hunter, capture,
processor filtering and source race suites pass, as do the complete `all,li`
processor, hunter and hunter-filtering race suites. Real tap capture/application
composition cases also pass 20 repeated race runs. Manual checks and all-language
builds pass; changed rendered hunt, tap, RADIUS and BPF guidance is reviewed in
English, Catalan and German. Required Go gates use a committed-event-API overlay
through an explicit `GOFLAGS` make argument, excluding existing API drafts.
Privileged live capture, CUDA runtime/link qualification and native Windows
execution are not claimed. Task-owned temporary verification files are cleaned.


### Namespace aliases, sample coherence and staged event identity

The namespace-alias requirement is verified across every hierarchical codec
registered by the selected-file loader: YAML/YML, JSON and TOML. Existing recursive
merge code already combines complementary leaves for all four root/hunter alias
families. New actual-codec regressions verify identical typed booleans, zero and
lists of records; unequal values/types/lists and object/scalar conflicts fail
before replacing the selected configuration. Canonical documented environment
and changed CLI values override their own leaf without deleting complementary
file leaves. Root HTTP, hunter HTTP and a shared processor object remain
independent. Flat dotenv/env files cannot materialize section objects; their
alias-shape errors stop command activation without publishing the rejected file.
No undocumented process-environment aliases are introduced. This completes the
namespace composition row, not the broader setting-by-setting configuration
qualification rows.

Linux resource sampling now shares one sample-scoped cgroup membership/mount
observation between CPU capacity and memory limits, then verifies that topology
before publishing. An observed migration or mount change marks capacity and
memory-limit availability unknown while retaining independent process CPU/RSS
observations. Each later sample rereads current membership and visible ancestor
limits. The timestamp belongs to the observation and is preserved when the whole
Metrics snapshot is published. CPU membership validation matches the strict
memory parser and controller-list parsing handles kernel whitespace. A hierarchy
with no memory controller remains unlimited independently of an unrelated
mountinfo read failure.

Existing and new executable tests cover first/unavailable CPU samples, counter
and clock regressions, fractional quota and affinity, changing visible v1/v2
ancestors/membership/mounts, unavailable versus zero RSS, finite-zero versus
unlimited/unknown limits, and atomic publication of complete snapshots with their
observation time. Linux procfs does not provide an atomic multi-file kernel
snapshot: the topology endpoint check rejects observed migration rather than
claiming physical simultaneous sampling or entitlement from hidden ancestors.
The complete sampling implementation and sampling verification rows are now
checked. The broader wire telemetry, ownership counters and integration gates
remain separate. These three verified closures move progress to 144/291 checked
and 147 unchecked.

Tap now prepares an event producer rotation without publishing it before source
retirement. Old runtime flush and accepted custody use the original session;
application commit must succeed before the new producer identity is published.
Rejected application commit leaves the previous identity in place. Prepared
rotations reject stale/consumed proposals and generation exhaustion; direct
rotation also refuses overflow instead of reusing an earlier deterministic
session. Aborting staging never undoes a committed rotation. This is a narrower
ordering correction: event-runtime reset, actual capture activation and durable
store transitions are not thereby a complete rollback transaction.


### Independent event loss reporting during PAUSE

A versioned management RPC now reports an original immutable loss-only event
carrier independently of ordered event custody. Registration negotiates version
1 and issues a fresh generation token. Reports must match that registration and,
when registration has a verified TLS peer, the same certificate fingerprint.
Configured node IDs remain independent of certificate hostnames, preserving the
existing registration contract. Relay reports require delegated source authority.
Version-zero peers remain compatible with an explicit notice that independent
PAUSE loss reporting is unavailable.

The event sender can find a loss-only carrier behind an unsent payload prefix
while paused. It persists a separate loss-offer history before reporting, without
advancing ordinary offered history, pacing admissions or cumulative ACK authority.
Independent receipts never dequeue the carrier or preceding payload. Replacement
streams reoffer retained carriers; the receiver deduplicates them. RESUME sends
the original batches in order. A separate cancellable worker keeps receipt waits
from blocking stream controls or resumption and joins before spool shutdown. The
sender's additive spool-format-one metadata permits safe reoffer by older readers
without granting ordinary ACK authority.

Reliable processor ingress retains independent receipts in an exclusively owned
sidecar under the existing shared ingress byte budget. Adoption bootstraps the
sidecar before writing checkpoint version two; missing proof after adoption fails
recovery, and older checkpoint readers cannot silently discard this authority.
An uncertain receipt commit fences both receipt and ordinary WAL mutation.
Ordinary replay, including recovered WAL records, must agree with the retained
carrier identity and digest. Memory-only ingress exposes volatile receipts.
Processor status reports bounded receipt counts, retained bytes, uncertainty and
saturation. Loss counts describe reported observations across distinct carriers;
coverage can overlap, so they are not unique lost-event totals and must not be
added to heartbeat totals. Broader delivery-counter and wire-telemetry work
remains open.

Executable sender and paired processor tests cover memory-only and reliable
profiles, an earlier unsent payload, receipts lost after commit, re-registration,
reconnect deduplication, byte-identical ordered resumption, cancellation and
hostile ordinary ACKs. Receiver tests cover stale generations, relay authority,
certificate binding without a node-ID/SAN constraint, ownership, shared capacity,
uncertainty, restart and checkpoint compatibility. Existing injected-clock tests
cover persistent SLOW deadlines, long idle periods, control changes and connection
replacement for best-effort raw, reliable raw and event senders; these complement
the raw and event PAUSE loss paths.

Management bindings were regenerated with stable
[protoc 36.2](https://github.com/protocolbuffers/protobuf/releases/tag/v36.2),
[protoc-gen-go 1.36.12](https://github.com/protocolbuffers/protobuf-go/releases/tag/v1.36.12)
and [protoc-gen-go-grpc 1.6.2](https://github.com/grpc/grpc-go/releases/tag/cmd%2Fprotoc-gen-go-grpc%2Fv1.6.2),
preserving the management descriptor source path. Runtime dependency versions and
existing event API drafts are unchanged by this increment.

The running-tap rejection regression also exercises real source and processor
barriers: a rejected application commit retains the previous event identity and
filter authority, stops the fenced tap and opens no replacement source. This
supports the staged identity ordering correction without closing the broader
atomic-publication requirement.


The independent event-loss implementation and complete SLOW/PAUSE verification
rows are now checked. Together with namespace composition and the two sampling
rows, this increment moves progress from 141 to 146 of 291 checked, with 145
unchecked. Broader readiness/control-envelope, delivery counters, telemetry,
destination authority and atomic publication requirements remain open.


Final combined qualification passes `make test`, `make build-matrix` and
`make verify-no-li`: full tests, all nine supported non-CUDA binary builds,
package partitions, vet and LI exclusion. Affected configuration, resource,
event, authentication, hunter and processor support race suites pass, as do the
complete `all,li` processor, hunter and hunter-filtering race suites. Manual
checks, all-language builds and rendered review of changed English, Catalan and
German chapters pass. Go qualification uses an explicit make `GOFLAGS` argument
with the committed-event-API overlay, leaving existing event API drafts outside
this increment. Privileged live capture, CUDA and native Windows qualification
are not claimed. Task-owned verification files and generation tools are cleaned.


### Custody accounting, control atomicity and live heartbeat health

Reliable raw packet forwarding now increments the legacy forwarded and replayed
packet-product counters at `AckOutcome.Advanced`, alongside the lifetime-owned
delivery observer. A canceled custody waiter or cleanup error after committed
receipt no longer hides that delivery. The forwarding manager does not count a
successful `SendNext` return again. Exact duplicates, wire attempts, loss-only
receipts and failed/uncertain commits do not create unique packet delivery.
Best-effort memory and disk paths still count only successful whole-message
`Send` completion. Barrier tests cover blocked, successful and failed sends;
real signed receipt tests cover canceled waiters, committed cleanup errors,
duplicates and loss receipts. The real mTLS hunter restart fixture proves zero
forwarded while disconnected and exactly three committed products after recovery.
Event delivery remains in event units, and local tap receive counts are not
reinterpreted as hunter packet handoff.

Event control validation now rejects unknown fields in nested NACK ranges before
publishing flow, rewinding retransmission or touching custody. The regression
first failed against the prior implementation, which accepted that malformed
range. Initial acceptance matrices reject malformed ACK/NACK/flow/error/profile
and unknown fields before the candidate callback or any backlog offer. Raw
readiness matrices cover control-only, receipt-only and combined envelopes, and
prove invalid combined envelopes leave readiness, flow, width and receipt state
unchanged. Existing real signed batch receipts attached to invalid flow, error
or ACK envelopes leave custody intact. A restored raw spool test preserves
pending losses and identity, rejects an earlier smaller signed loss snapshot,
accepts exact current coverage without deleting payload, and refuses unoffered
or wrong-destination batch receipts. Existing event checkpoint/journal restart
and prior-stream ACK tests exercise persisted offer authority, future ACK
rejection and legacy histories. Wrong-source and wrong-session event clients
cannot consume the fixed spool even with an otherwise valid historical ACK.
These close the full field-presence and receipt
history verification rows; broader startup backlog combinations remain open.

Health observes retired forwarding ownership as well as the last selection
state. A reconnecting or canceled current route cannot remain healthy while its
workers join; stale disconnect callbacks cannot degrade its successor. Exact
real heartbeat acknowledgements exercise connecting, negotiating, retry,
cooldown, ready, capture-pending, expired authority/renewal, source fault,
stopping and terminal states. Separate real hunter integrations inject a closed
reliable event spool and producer sequence exhaustion through the production
dispatcher while an independently owned heartbeat transport keeps succeeding.
A third real authority-publication integration joins the old file-backed native
source, commits the replacement application authority and then fails replacement
source installation. The production published-failure fence retains that new
authority, blocks capture and latches the original permission failure while the
independent heartbeat keeps acknowledging. Heartbeats report ERROR repeatedly
and retain the original cause across later cleanup errors. Existing
signed-authority, source-fault and authentication retry
qualification complements these cases. This closes lifecycle health and its
fatal-fault verification, without claiming that remote cause diagnostics or the
broader telemetry schema is complete.

The existing actual-codec alias matrices have also been inspected and rerun:
YAML/YML, JSON and TOML exercise complementary/identical/conflicting leaves across
all four alias families, a separate processor object, shared versus hunter HTTP,
and canonical environment/flag precedence. Rejected files cannot partially
replace selected configuration. This closes the corresponding verification row.
No wire signature inputs, receipt identities, storage versions or runtime
dependency versions change in this increment. Existing event API drafts remain
excluded from qualification and commits.


### Early source, accelerator and transport selection

Hunter native construction now validates interface identity syntax, GPU backend
names and negative native GPU batch counts before persistent state or provider
callbacks. Omitted native interface/backend/batch values retain their previous
meaning. Command paths use a shared strict boolean/string/count resolver for
GPU selection, rejecting malformed explicit values before debug listeners,
stores or capture. Generic and VoIP hunter/tap commands consume supported explicit
CPU-SIMD file configuration in non-CUDA builds instead of silently ignoring it.
Other protocol commands reject explicit ineffective GPU-selection requests.
CUDA-specific CLI flags remain build-specific. Known unavailable backends keep
the existing CPU fallback contract; invalid enum names no longer take that
fallback. This is a configuration behavior change for previously ignored or
invalid requests, with no stored-artifact or peer protocol migration.

Tap applies the same interface validation before debug startup and in its checked
source builder. Its preflight now delegates actual TLS credential validation to
the processor's existing security validator before opening the debug listener;
New/Start retain the same checks. Existing strict case-insensitive production
mode and TLS/mTLS rules are unchanged. Tests cover malformed names/settings,
unknown backends, false/typed overrides, unsupported protocol requests and no
provider/store/debug effects. Real credential fixtures cover missing/invalid
roots, half pairs and mismatched certificate/key pairs. An actual tap
application matcher built from explicit CPU-SIMD configuration selects Alice
and rejects Bob; backend tests verify enabled CPU-SIMD initialization. Device
existence/access and actual accelerator availability remain activation checks;
preflight does not open an unauthorized receiving handle to probe them.

The early interface/backend/security row is now checked. Including the six
verified accounting, control/history, alias and health closures, progress is
153/291 checked with 138 unchecked. Broader arbitrary-setting typing, effective
configuration diagnostics, stage counters, wire telemetry and complete atomic
publication remain open. Hunter/tap references and English, Catalan and German
manual guidance describe supported configuration and fallback behavior.


Final qualification passes `make test`, `make build-matrix` and
`make verify-no-li`, including supported non-CUDA binary builds, package
partitions, vet and LI exclusion. Complete affected sender/connection/statistics,
configuration, accelerator and TLS race suites pass. Complete `all,li` processor,
hunter and hunter-filtering race suites also pass. Repeated focused control,
identity, recovered-loss and healthy-heartbeat fault cases pass. Manual checks,
all-language builds and rendered hunt/tap guidance review pass in English,
Catalan and German. All Go checks use the committed-event-API overlay with an
explicit make `GOFLAGS` argument where applicable. Existing event API drafts
remain unmodified by this increment. Privileged live capture, CUDA link/runtime
and native Windows checks are not claimed. Task-owned verification files are
cleaned after terminal test sessions; no shared Go cache is removed.


### Failover generation ownership and bounded mail previews

Failover retains a positive cooldown even for the valid minimum one-nanosecond
configuration; equal jitter previously rounded this case to zero. Failure
history saturates rather than wrapping to the initial backoff. Injected-time
boundary tests cover earliest all-down recovery, independent endpoint cooldowns,
sticky healthy backup selection and maximum-duration/history boundaries. Real
packet and event manager tests hold canceled media/control owners behind a join
barrier and prove that no successor registration or generation starts before
release. Concurrent stale callbacks cannot cancel the replacement. Existing
setup-timeout isolation, ordered fallback, reconnect budgets and cancellable
all-down waits complement these cases. This closes the complete sticky-failover
and cancellation-before-replacement row; it does not replace the broader shared
shutdown coordinator and total-deadline requirements.

Native POP3 previews now apply the byte limit to sanitized UTF-8, retain blank
line structure and reset between completed transactions. Invalid input can no
longer expand beyond the configured encoded-preview bound during final emission.
Strict sniff/tap body settings reject malformed booleans, negative/overflowing
counts and invalid selected types before capture, debug or output effects.
Local explicit zero preserves the existing 64 KiB default, not unlimited body
retention; the existing hunter-specific zero policy is unchanged. Native SMTP
and POP3 body opt-in remain functional. Unsupported explicit native IMAP/all and
tap non-SMTP body requests fail clearly instead of silently accepting an
ineffective mode. Body-off all-protocol operation remains available. The broader
IMAP/POP3 hunter/tap analyzer integration remains open elsewhere in this plan.

Tap SMTP body opt-in now reaches its actual processor/event runtime with a
dedicated preview bound, independently of file-analysis size limits. Explicit
false overrides a separate log-preview opt-in, while omission preserves it.
Actual finite-source tests exercise body off, full opt-in and a three-byte bound
through completed SMTP events and attachment analysis. Native POP3 reassembly,
UTF-8 expansion, transaction reset, malformed no-output startup and dedicated
SMTP runtime-limit tests cover the corresponding boundaries. Routine sniff/tap
mail startup diagnostics report counts and enabled state rather than selector
addresses, sender, recipient, subject, mailbox or command text. Intentional
selected protocol/event output is unchanged. These changes close the body-opt-in,
content-bound and mail-diagnostic row, not the broader all-protocol diagnostic
consistency or bounded-session rows.

### Source counter lifetimes and saturation visibility

Hunter collector-owned cumulative counters now clamp at their representable
maximum and carry a sticky saturation marker; the compatibility dropped sum also
saturates without corrupting its component stages. Capture-buffer signed
counters cannot wrap negative. A shared run-owned observation retains final
old-buffer drops/demotions before replacement and accumulates the new buffer's
counts once. It retains only the current owner and samples the provider inside
its serialization boundary, so concurrent heartbeat and data publishers cannot
recount an observed generation. Queue occupancy/capacity remain current
approximate gauges. Collector counter snapshots use a barrier that preserves
causal captured/matched counts while producers run. Reliable legacy replay counts
also clamp instead of wrapping after unique committed custody.

Additive `counter_epoch` and optional `counters_saturated` fields travel in both
management HunterStats and packet BatchStats, with pipeline adapters preserving
presence and immutable values. Epochs are opaque, process-local collector
lifetimes: route/buffer replacement preserves them; a restarted collector gets a
new one independently of recovered durable custody. Explicit false reports no
detected overflow, true qualifies scoped counts as lower bounds, and absence is
unknown. Independent detector/media/raw-delivery lifetimes and resource/slot
gauges are outside this marker's scope. Native tap owners currently omit
unsupported metadata rather than fabricating a lifetime or measured false.
This increment does not close the complete all-owner counter/telemetry rows.

Processor heartbeat storage preserves metadata in detached status/topology
snapshots; no-stats heartbeats retain the previous observation, explicit legacy
stats restore unknown availability, and registration resets the source lifetime.
CLI JSON, remote domain types and all TUI topology paths preserve those values.
Remote Statistics displays a lower-bound warning and withholds the drop-rate
heuristic on saturation. Node activity comparisons reset across epoch changes
and do not infer growth from saturated counts. Actual RPC-to-CLI tests, copied
optional-value tests and repeated UI lifetime transitions verify consumption.

A shared real batch/heartbeat fixture compares the same controlled counter
snapshot across route and buffer replacement, including final old-buffer losses,
aggregate saturation and an absent current buffer. Concurrent saturation and
snapshot tests cover every collector increment surface. The real mTLS raw
restart fixture verifies fresh collector lifetime independently of recovered
records and receipt accounting. Dynamic prior-schema readers preserve the exact
new telemetry bytes and original signed raw receipt digest on replay, including
nil, explicit false and true saturation. Retained batch metadata is historical;
it is never rewritten into a current source observation.

Before this wire change, compatibility was verified as additive unknown-field
retention rather than a receipt/signature-input revision. Older consumers may
omit the extra telemetry and therefore provide unknown continuity/saturation;
new consumers preserve that distinction. No storage format, receipt identity,
signature domain or runtime dependency version changes. Data and management
bindings were generated using stable
[protoc 36.2](https://github.com/protocolbuffers/protobuf/releases/tag/v36.2) and
[protoc-gen-go 1.36.12](https://github.com/protocolbuffers/protobuf-go/releases/tag/v1.36.12),
checked against their official latest releases before regeneration. Existing
event API drafts remain outside this increment.

The two complete verified closures move progress to 155/291 checked and 136
unchecked. Broad shared shutdown, authenticated destination binding, signed-wire
envelopes, full native-tap counter ownership, remaining stage-unit contracts and
all-scope telemetry qualification remain open.


Final combined qualification passes `make test`, `make build-matrix` and
`make verify-no-li`, including full all/LI tests, supported non-CUDA binaries,
package partitions, vet and LI exclusion. Complete `all,li` processor, hunter and
hunter-filtering race suites pass. Affected producer, capture, failover,
consumer, source, raw-digest, email, command and TUI race suites pass; focused
saturation, generation, body-preview and metadata cases also pass repeated runs.
Manual checks, all-language builds and rendered changed mail/operations guidance
pass in English, Catalan and German. Required Go gates use the committed-event-API
overlay through an explicit make `GOFLAGS` argument, leaving existing event API
drafts unmodified. Privileged live capture, CUDA link/runtime and native Windows
checks are not claimed. Task-owned generation tools, overlays and verification
files are cleaned after all sessions terminate; the shared Go cache is retained.

### Signed input compatibility vectors

Fixed independently assembled fixtures now cover policy versions 1 and 2, media
proof v2 and raw receipt v1. Production encoders and Ed25519 signing/verifying
paths match the exact expected input and signature bytes. Ordering and unknown
field checks preserve current per-artifact behavior, including authenticated
nested raw-loss unknowns. See [the signed wire contract](../signed-wire-vectors.md).
No signed prefix, wire schema or durable representation changes in this increment.
Raw pre-decode validation, negotiated producer/verifier compatibility and other
phase 9 rows remain open. Qualification is recorded after combined checks below.

### Native source counter continuity

Native tap sources now create their own counter epoch before capture. A shared
status/batch snapshot barrier preserves owned capture, selected-product, byte,
batch, rejection and retirement observations. Additions and compatibility sums
saturate with a sticky marker. A bounded buffer observer carries the quiesced
old buffer's final tail across replacement without recounting it; queue gauges
continue to describe the current buffer. Actual finite-input tests retain one
original count per backend record and preserve historical batch metadata after
later saturation. The virtual hunter projection carries the native epoch and
optional marker, while foreign GRPC sources retain unknown metadata.

See [native source counter scope](../native-source-counters.md). The broader
counter rows remain open: independently recreated analysis, dispatch, routing,
media, TCP and detector owners do not yet establish one source lifetime, loss
taxonomy or common observation barrier. Saturating their final projected sum
does not qualify every contributing counter's internal arithmetic.

The signed-vector/native-counter increment passes the required
`make GOFLAGS=-overlay=<draft-excluding-overlay> test build-matrix verify-no-li`
gates. The affected `all,li` race suites pass for native source, processor,
filter policy, raw receipts and legacy media wire compatibility. CUDA device
qualification remains unexecuted; no additional full-plan closure is claimed.

### Typed VoIP capture controls

The five `hunter.voip` capture controls (`udp_only`, `sip_ports`,
`rtp_port_ranges`, `signalling_policy`, `media_policy`) now use strict shared
boolean/string resolution and explicit canonical `LIPPYCAT_HUNTER_VOIP_*`
environment bindings. Explicit flags outrank environment, selected YAML and
unchanged defaults. False and empty strings retain presence; empty policy text
keeps the existing default policy. Wrong native types and invalid selected values
fail before capture, debug listeners, stores or network startup. Valid higher
priority values can replace invalid lower-priority leaves.

One resolved candidate feeds ordinary BPF, admission constraints and checked
runtime policy fields. Existing port parsing, capture restrictions, processor
media behavior and defaults are preserved. This adds documented environment
bindings and rejects previously coerced malformed values; it changes no wire or
retained-data representation. Full configuration typing/environment rows remain
open for other settings.

Tests cover every control's precedence and false/empty override behavior,
malformed native values and environment, preflight and runtime resource-free
rejection, actual BPF packet decisions, admission configuration and detached
slice ownership. The hunt manual and German/Catalan catalogs describe the same
five bindings. `make manual-check manual` passes 47 checks and builds all three
editions; each translation covers 6,289 current messages. Rendered hunt chapters
were reviewed in all three editions.

### Local event loss boundaries and terminal observation

The forwarding sink now retains count-only loss and the count-only portion of
mixed records, using unioned exact range coverage. Explicit loss-only flush and
restart preserve both portions without inventing sequence identities. Dispatcher
refusal observations distinguish assignment stages. Exact drop notification
covers locally minted identities that become inaccessible after partial batch
allocation or cancellation; retryable preidentified input retains caller custody
and produces no false final-loss proof.

Pure sink/client/spool metadata snapshots separate volatile local pending loss,
committed unbatched loss and retained carrier observations. They qualify failed
recovery, closure, uncertainty, metadata capacity, saturation and terminal
sequence exhaustion without flushing, expiring, offering or retiring work.
Terminal metadata remains locally observable without a later ordinary event.
Duplicate sink attachment cannot replace that responsibility. Ordered loss
callbacks execute after metadata/capability locks release, and an actual loss
callback can safely read its own snapshot.

See [event loss observation](../event-loss-observation.md) for units and bounds.
The pending-loss row remains open: heartbeat, processor, CLI and TUI publication
of these local observations still needs implementation. Independent cumulative
stage counters and best-effort loss-only reports are not substitutes for that
path. No event schema, signed input or durable record format changes here.

The typed-VoIP/local-loss increment passes the required
`make GOFLAGS=-overlay=<draft-excluding-overlay> test build-matrix verify-no-li`
gates. Final `all,li` race checks pass for the complete hunter command suite,
events, event spool/forwarding and hunter packages. Post-callback processor
consumer and upstream race checks pass for event ingress, WAL/recovery,
protocol/log output and tap identity/provenance. The loss callback regression
also passes repeated race runs after its valid DNS fixture reaches actual spool
exhaustion. CUDA execution remains untested, and the broader checklist rows stay
open as described above.

### Pending event-loss status and terminal publication

`HunterStats.event_loss_status` now carries versioned observations through the
hunter heartbeat, processor manager, status/topology RPCs, remote conversion,
CLI JSON and TUI statistics. The collector and dispatcher publish independent
measurement epochs. Nil, unsupported versions, known absent owners and observed
empty populations remain distinct. Health-only reports preserve the prior
observation; stats-bearing legacy reports and re-registration clear availability.
Every consumer owns its nested protobuf snapshots.

The finite kind catalog reports count-only observations, exact cardinality and
range units separately for volatile local pending loss, spool-pending metadata
and retained carrier observations. Retained populations can overlap. Source
snapshots never flush, expire, offer, retire or perform storage I/O. Sender-spool
durability is independent of the processor ingress profile; local pending loss
remains volatile. Closed, unavailable, uncertain, checkpoint, capacity, terminal,
sequence-exhaustion and saturation qualifiers survive the full status path.

In event mode, the first terminal source fault atomically freezes its current
registered control lane before canceling producers. Source/control contexts are
separate. Policy receivers and payload owners join before capture and event
finalization; settled pending-loss metadata is published once through that same
registration before control joins and spool ownership is released. No successor
or reconnect is created for diagnostics. Concurrent faults cannot cancel source
work before the winning freeze. Failed/canceled final publication preserves the
first terminal cause. An unavailable lane, failed transport or caller cancellation
still cannot guarantee remote delivery; local errors remain authoritative.

| Implementation | Verification |
| --- | --- |
| [Source status/provider](../../internal/pkg/hunter/event_loss_status.go) and [schema](../../api/proto/management.proto) | Bounded kinds, source/dispatcher epochs, actual spool durability, nil/qualifier mapping and read-only storage/metric/frontier snapshots |
| [Final source lifecycle](../../internal/pkg/hunter/event_final_status.go) and [connection ownership](../../internal/pkg/hunter/connection/final_status.go) | [Actual source-to-mTLS-processor terminal loss](../../internal/pkg/hunter/event_final_status_integration_test.go), [concurrent fault freeze](../../internal/pkg/hunter/fault_freeze_order_test.go), pinned-generation/failure/parent-cancellation tests and [held policy receiver join](../../internal/pkg/hunter/filtering/subscription_join_test.go) |
| [Processor/status transport](../../internal/pkg/processor/event_loss_status_rpc_test.go) | Real heartbeat to status, topology and JSON; terminal/exhausted/uncertain/full flags, deep detachment, health-only retention and registration/legacy reset |
| [TUI observations](../../internal/pkg/tui/components/statistics_event_loss.go) | All three topology paths, unavailable/unsupported/no-owner cases, finite kind rendering, saturation and overlapping-population labels |

This is an additive telemetry field and fixed diagnostic enum. Existing peers
that omit/drop it remain unavailable; no custody negotiation, event schema,
receipt/media signing input or retained record format changes. Management code
was generated with the verified stable libprotoc 36.2 and protoc-gen-go 1.36.12;
no gRPC method regeneration was needed.

### Functional SIP TCP idle-timeout configuration

`hunt voip --tcp-sip-idle-timeout` now reaches the actual SIP stream factory.
Explicit CLI outranks `LIPPYCAT_VOIP_TCP_SIP_IDLE_TIMEOUT`, the existing shared
YAML key `voip.tcp_sip_idle_timeout`, and the unchanged zero-to-120s default.
Strict duration text and native integer-zero handling reject malformed types,
negative spellings, overflow and nonzero values truncated below one nanosecond
before startup resources. Valid higher-priority values override invalid lower
leaves. The equivalent flag default spelling `0` preserves existing help output.

Tests cover CLI/environment/YAML precedence, explicit zero, invalid native
shapes/null ancestors, resource-free preflight/runtime rejection and the real
factory reclaiming an unclassified stream after partial data in both directions.
Initial no-byte timers, state-specific timeouts and established-SIP retention
retain their existing behavior. The broader typed-settings and shutdown rows
remain open; this does not establish a complete shutdown coordinator or a new
performance gate.

The pending-loss/SIP-duration increment passes the required
`make GOFLAGS=-overlay=<draft-excluding-overlay> test build-matrix verify-no-li`
gates and the complete affected `all,li` race suites across hunter, connection,
filtering, events, processor, remote conversion, shared types, hunter commands,
status JSON and TUI packages. Independent review covered producer/status
ownership and final control lifetime. The actual source/storage-failure path and
concurrent first-fault freeze tests also pass twenty repeated race runs.
`make manual-check manual` passes 47 checks and builds all three editions; German
and Catalan each cover 6,293 current messages. Rendered hunt and configuration
reference chapters were reviewed in every edition. CUDA device execution remains
unexecuted; other checklist rows remain open.

### Signed ingress compatibility decision

This increment keeps the existing policy v1/v2, media proof v2 and raw receipt v1
signing inputs, prefixes, protobuf field numbers and storage formats. It adds a
receive-side check of original bytes before protobuf can merge duplicate fields
or normalize scalar encodings. Ordinary stock-protobuf peers continue using the
`proto` content subtype. There is no fallback that weakens TLS or authentication.

Known fields in protected artifacts must use unambiguous encodings. Inputs with
duplicate singular fields, oneof aliases, duplicate semantic map keys or
nonminimal known encodings are rejected, even where an older decoder merged them.
Policy producers and consumers share a 4 MiB complete envelope, 10,000-filter,
depth-32 and 100,000-field budget; older oversized policies are rejected rather
than truncated, rewritten or automatically migrated. Operators must publish a
smaller policy through the existing authenticated authority before upgrading a
node that retains an oversized policy. Invalid retained state fails closed.
The existing stronger key, certificate, identity and collection checks remain.

Raw receipt v1 keeps its existing authenticated nested loss-range unknown bytes,
including the existing protobuf decoder behavior for unknown tag/value encodings;
the policy budget does not become a smaller receipt limit. Media proofs keep their existing 1 MiB limit. Existing golden
vectors and historical artifacts remain the reference for unchanged signed
inputs. This is stricter ingress validation, not completion of protocol revision
negotiation, key rotation or retained-data migration; those rows remain open.


### Bounded signed artifacts at receiving boundaries

The shared `signedwire` parser checks known signed roots and the singular wrapper
paths that lead to them before protobuf decoding. Known scalar/tag/length
aliases, duplicate singular messages, colliding oneofs and duplicate semantic map
keys are rejected. Packed elements count toward traversal; signed int32/enum
sign extension and fixed-width map default keys retain valid protobuf behavior.
Unknown policy/media fields remain rejected; receipt-v1 nested unknown values and
groups retain their existing authenticated decoder behavior with bounded depth.
Ordinary unrelated fields retain stock decoding. Adapter-defined learned proof
contents remain opaque, while duplicate/nonminimal outer proof occurrences are
rejected; the VoIP consumer validates the retained proof bytes before decoding.

Every production gRPC client constructor and the processor server explicitly use
the validating stock-compatible `proto` codec, including pooled and downstream
connections. Policy state recovery, opaque policy/media authority consumers, raw
sender WAL recovery/orphans, receiver custody replay and the disk overflow reader
validate original bytes before decoding. Failed durable recovery preserves the
original record; cryptographic authority, destination/digest/sequence and commit
checks remain in their existing owners. Validating a structure alone grants no
authority and retires no custody.

The complete policy envelope now shares the 4 MiB / 10,000-filter / depth-32 /
100,000-field limits across pre-decode consumers, direct verifier calls and
producer checks before cloning. Existing identifier, grant/scope and signature
bounds are also checked before typed allocation. Golden signing inputs and
historical media/receipt compatibility vectors remain unchanged.

The initial raw pre-decode increment left configurable aggregate byte/rule limits
on outer media updates in their typed receiver. The configured subscription
limits added below close that gap without a fixed policy-specific cap or default
rule-count substitution. Revision negotiation, key rotation and retained-data
upgrade/replay qualification remain open.

### Functional hunter pattern controls and early cancellation

`voip.pattern_algorithm` and `LIPPYCAT_VOIP_PATTERN_ALGORITHM` now configure the
actual SIP user, phone and SIP URI CPU matchers for every hunter command. The
VoIP-only CLI flag has highest priority. Strict native enum parsing accepts
`auto`, `linear` and `aho-corasick` before startup effects; valid higher-priority
settings replace invalid lower-priority leaves. The algorithm survives policy
replacement and is projected in CPU-only and accelerated startup paths.

Every explicitly supplied hunter pattern-buffer budget is rejected as unsupported,
including the old `64` placeholder, rather than reported as an enforced memory
bound. Omission retains the legacy default without claiming budget enforcement.
The README, command help and English/German/Catalan manual reflect this behavior;
sniff/tap controls and broader memory-accounting work remain unchanged and open.

A race run also exposed a related early-start shutdown result regression: caller
cancellation before connection-manager creation returned an error for a live
source, although later live shutdown returns success. Early live cancellation now
joins capture owners and returns success; the deferred first-fault latch still
returns actual terminal errors. Finite-source cancellation retains its existing
error behavior. Deterministic barrier tests hold the store lock until source
cleanup exits, check that no connection manager starts, and preserve a fault
raised during cleanup. Focused race tests repeat this path twenty times.

This increment passes the required
`make GOFLAGS=-overlay=<draft-excluding-overlay> test build-matrix verify-no-li`
gates, including all supported non-CUDA builds and package vetting. Affected
`all,li` race suites cover the parser, policy, hunter/connection/filtering,
processor/upstream/downstream, raw stores, remote/status clients and hunter
commands; repaired startup and matcher paths also pass twenty repeated race runs.
Raw unary/stream tests prove ambiguous controls never reach policy mutation or
retire an actual sender spool, while stock peers and canonical controls still
work. Recovery injection preserves original durable bytes on rejection. Boundary
tests include exact 4 MiB framing, inclusive filter/field/depth limits, packed
work, semantic map keys and retained receipt-v1 unknown encodings.

`make manual-check manual` passes 47 checks and builds all three editions. German
and Catalan each cover all 6,296 current messages; the changed hunter chapter was
visually reviewed in every edition. CUDA device execution remains unexecuted.
The completed policy-envelope row brings the plan to 158 checked and 133 open
items; the broader typed-settings, aggregate media ingress and compatibility rows
remain open.


### Configured control-update limits and signing profiles

Media-rule grant, legacy retry and generic learned-rule subscriptions now pass
an immutable codec limit snapshot from the same resolved settings as their
receiver. Complete raw message bytes are checked before materialization, and raw
addition and removal occurrences are counted separately before typed protobuf
allocation. Configured limits above the default remain valid; there is no global
replacement rule count or policy-specific traversal cap on unrelated traffic.
Existing stateful receivers still enforce cumulative snapshot bytes and staged
rule counts before appending or publishing each bounded chunk.

Real verified-mTLS tests exercise all three receiving paths, exact byte/count
boundaries, oversized additions/removals, snapshot staging, cumulative rejection
and missing-begin rejection. Failed setup publishes no receiver and leaves the
rule store unchanged. Count/byte failures cannot trigger a legacy retry; an
actual unsupported-version response retains the established ordinary v2-to-v1
retry. LI-owned capture keeps its existing no-downgrade behavior. No signing
input, schema, version negotiation or storage format changes.

Golden policy v1/v2, media v2 and receipt v1 inputs are now authenticated under
Ed25519, ECDSA P-256/P-384/P-521 and RSA 2048/3072 with independent x509 signature
checks and separately loaded producer/receiver verifiers. Tests reject wrong
keys, wrong prefixes, tampered values, weak RSA and mismatched private keys.
ECDSA signatures are randomized; exact golden Ed25519 bytes remain unchanged.
These tests qualify current signing profiles, not old-binary or cross-language
interoperability. Valid protobuf framing now reaches the exact complete 4 MiB
signed-policy, 1 MiB media and 10 MiB receipt ceilings and rejects the next byte;
existing tests retain exact field/filter/depth and known-encoding checks.

These verified paths close the raw signed pre-decode and golden/profile/boundary
rows. Unsigned candidate metadata allocation, revision negotiation, retained-data
upgrade/key rotation and their broader qualification rows remain separate work.

### Owned libpcap read-timeout configuration

Every hunter command resolves top-level `pcap_timeout_ms` from canonical
`LIPPYCAT_PCAP_TIMEOUT_MS`, then legacy `PCAP_TIMEOUT_MS`, then native YAML and
the established 200 ms default. There is no new flag. Explicit zero selects the
same default; negative, empty, malformed, wrongly typed and overflowing values
fail before debug, capture, stores or control startup. Valid higher-priority
leaves replace malformed lower-priority ones. The upper bound is libpcap's actual
signed C integer millisecond range, not an agent-selected performance target.

An owned optional request passes through hunter configuration, capture manager
and capture options into the live backend. Subsequent caller/global mutation
cannot alter it. Immutable file sources do not apply the setting; a live source
without the optional typed configuration capability fails before opening.
Shared callers that omit the typed request keep their existing nonpositive
fallback; a positive value beyond the backend range is rejected before opening.
Startup diagnostics expose only requested/effective configured milliseconds,
units and configured live/offline applicability. They do not measure OS wakeup
behavior or establish a shutdown latency guarantee. Broader diagnostics and
configuration-family rows remain open.

The configured-ingress/read-timeout increment passes the required
`make GOFLAGS=-overlay=<draft-excluding-overlay> test build-matrix verify-no-li`
gates, including supported package vetting and non-LI symbol isolation. Affected
`all,li` race suites pass across signed-wire, policy/profile verification,
hunter/capture, shared capture/backends, both rule receivers and hunter commands.
The actual mTLS subscription matrix passes ten repeated race runs (210 cases);
read-timeout configuration, owned projection and backend tests pass twenty.

`make manual-check manual` passes 47 checks and builds every edition. German and
Catalan each translate all 6,297 current messages; the updated hunter guidance was
visually reviewed in all three editions. No dependencies, protobuf schemas,
signing prefixes or persisted artifact formats changed. CUDA execution remains
unexecuted. The plan now contains 160 checked and 131 open items.

### Ordinary admission and retained-input compatibility decisions

The next ordinary-queue increment preserves the best-effort overflow file format.
That buffer already deletes earlier `batch-*.pb` files at startup and authorizes
reads using its current owner's in-memory admission table; it is not a restart
replay store. An immutable, versioned local admission sidecar can therefore keep
original predicate/lifetime tokens beside the admitted record, bound to the exact
stored protobuf bytes and packet count. It must not become a wire proof or server
capture authority. Missing, mismatched or revoked ordinary evidence fails closed;
newly enabled predicates cannot rescue old bytes. Signed capture evidence retains
its separate verifier. Reliable committed records keep their immutable content,
digest and receipt contract; ordinary pre-custody admission and later committed
replay must be treated separately, never repaired by mutating offered records.
The broader restart/reliable authority row stays open until separately qualified.
The sidecar retains local selection metadata in RAM. The configured disk byte
limit still measures file bytes; it does not bound that metadata's RAM footprint.
Aggregate metadata accounting remains unfinished in the resource-budget rows.

The retained-input increment adds a configurable 67,108,864-byte default to
hunter/tap capture owners using `hunter.capture_payload_bytes` and
`tap.capture_payload_bytes`. Explicit command environment/file values must be
positive decimal counts; zero-filled typed owner configuration selects the
default. There is no new flag. Shared low-level capture callers that supply no
byte limit retain legacy behavior. One pool covers both input lanes and the
merger's current in-flight record across every interface in that capture owner;
regular-lane input can retain at most floor(3/4 of the total), while the priority
lane shares the whole pool. Existing packet-slot limits, SIP-first service,
fallback counters and TCP predecessor ordering remain applicable.

Charge actual packet-data lengths for admitted input, not claimed capture lengths. Failed
admission, fallback, cancellation, merger handoff and forced shutdown must settle
each reservation exactly once. Successful output handoff ends this input scope;
backend read buffers and unadmitted callers holding records are outside this pool;
output queues, collectors and delayed protocol owners remain separate unfinished
work. The default is a configurable resource choice, not a performance acceptance
gate or a claim that total process memory is bounded by 64 MiB.

### Original ordinary selection through best-effort queues

Generic packet selection, retained HTTP/mail output, RADIUS attribution and VoIP
SIP/RTP now hand off immutable local predicate tokens independently of reservation
callbacks. At observed admission, before custody admission and after best-effort flow/pacing
waits, the producer intersects only those original lifetimes with the current matcher. It
trims revoked direct/inherited claims, keeps surviving original alternatives and
rejects ID-only legacy claims when an application-policy owner is installed.
Equivalent continuous renewal survives; removal/re-addition or a new matching
predicate cannot rescue old queued bytes. Final send admission shares the policy
publication fence and releases it before encoding and transport I/O. The authority
owner checks the surviving claims after ordinary-token intersection; an expired
alternative cannot veto a still-valid original alternative. Schema and artifact
validation remain mandatory, including when another local branch could select.

SIP-all carries a separate immutable source-policy token. Processor-selected SIP
retains detached original dialog/selection scalars and a proof digest, checked
against the current resolver without retaining a parser or packet callback in the
disk sidecar. Signed and learned evidence retain their independent validators;
invalid artifact evidence cannot be bypassed by an ordinary match. RADIUS grouped
references retain separate local lifetimes and are trimmed without manufacturing
generic application IDs. Local tokens and dialog references never enter wire
schemas or become signed server authority.

The overflow file remains a length-prefixed protobuf. Current-owner sidecars bind
local evidence to the exact bytes and packet count; altered or unknown records
cannot acquire ordinary authority. These changes qualify memory and current-process
best-effort disk queues, with genuine producer-to-stream tests for partial
withdrawal, renewal, remove/re-addition, newly enabled predicates, HTTP/mail owner
conjunction, grouped RADIUS, SIP, multipart SMS, RTP and SIP-all. Immutable reliable
committed replay and broader tap/restart integration remain open, so their parent
rows are not checked off.

### Shared retained-input payload admission

Hunter and tap resolve the documented positive byte setting before startup and
freeze it in the capture owner. One pool spans all interfaces, reserved input
waiting for lane insertion, both input lanes and the merger's pending output.
Regular occupancy is a subset of total occupancy, capped at the documented
three-quarter share. Charges use packet-data length rather than capture metadata;
fallback transfers the same reservation and successful output handoff releases it.
Blocking finite sources resume when capacity is released, oversized records fail
without waiting forever, and cancellation/forced close settle abandoned leases.

Tests exercise real multi-source capture-owner sharing, quota boundaries,
priority fallback, regular TCP predecessor ordering, forged capture lengths,
blocked merger handoff, finite-source cancellation/resume and concurrent close.
The shared retained-input row is complete. The output/collector row, aggregate
metadata accounting and total producer-memory work remain open; backend readers
and callers awaiting byte admission remain outside this input pool.

These increments pass the required
`make GOFLAGS=-overlay=<draft-excluding-overlay> test build-matrix verify-no-li`
gates, including the supported package partitions and LI reference exclusion.
Affected `all,li` race suites pass for capture, hunter and its forwarding/buffer/
source owners, pipeline adapters, RADIUS, VoIP and hunter/tap commands. Focused
VoIP original-selection paths pass twenty repetitions, the EOF output finalizer
ten, and the final authority-order regressions three. No CUDA execution is claimed.

`make manual-check manual` passes 47 helper checks and builds every edition;
German and Catalan each translate all 6,306 current messages. Updated hunter/tap
input-budget and overflow guidance was visually reviewed in all three editions.
No dependencies, wire schemas, signing inputs or persisted overflow-file formats
changed. The plan now contains 161 checked and 130 open items.

### ESP ICV configuration compatibility decision

Hunter configuration will resolve the existing `esp_icv_size` setting strictly:
explicit command flag where available, canonical `LIPPYCAT_ESP_ICV_SIZE`, native
YAML, then the existing `-1` automatic default. Only `-1`, `0`, `8`, `12` and `16` are supported; YAML accepts native integers
or strict signed-decimal strings, matching textual CLI/environment parsing. Malformed, wrongly typed and unsupported explicit
values must fail before debug/capture/store/control startup rather than silently
becoming auto-detection, including when ESP normalization is disabled. Higher
priority valid leaves may replace malformed lower-priority values. This changes
hunter validation of explicit invalid configuration; it adds no flag, wire field,
persisted-data format or dependency and leaves shared legacy callers unchanged.


### ESP interpretation cache identity decision

ESP heuristic confirmation and IPv6 ESP continuation context will use exact local
observation identity, ordered retained encapsulation and directed validated outer
IP endpoints/version. Association identity additionally includes the actual SPI;
fragment identity includes the actual fragment ID. A noninitial fragment has no
ESP header, so it must not invent an SPI from its continuation bytes or consult a
cache under that invented value. Existing first-fragment context is the only
basis for the existing continuation transform.

A stripped VXLAN prefix may be retained as bounded immutable local metadata,
without changing public observation scope or protocol correlation policy. Unknown
or unrepresentable context cannot borrow a shorter cache key. Existing cache TTL
and nonrefresh behavior remain; aggregate live cache ceilings and the broader
clock migration remain unfinished. No cache is serialized, and no wire/storage
format or signed authority changes. Fixed-order traversal and complete
original/derived retention remain open work.

### Scoped ESP interpretation and strict ICV configuration

The shared live and ordered-file capture paths now stamp exact physical source
scope before ESP/VXLAN normalization. ESP association keys retain that full local
scope, a bounded ordered encapsulation prefix, the directed enclosing IP
endpoints/version and SPI. Fragment-context keys retain the same namespace and
actual fragment ID. Stripped VXLAN/ESP prefix facts survive derived views in
immutable local metadata, with closed-set retention validation/accounting. VLAN
headers retained in the current frame are not counted twice in the prefix.
Public observation scope and protocol correlation-sharing policy are unchanged.

Noninitial IPv6 fragments no longer treat continuation bytes as an ESP header,
borrow a fabricated SPI, or discard the first eight continuation bytes. They use
only exact first-fragment context and do not refresh its TTL. A new initial
fragment invalidates earlier context for its exact fragment identity before its
own validation, including short or rejected input. It cannot borrow the previous
first fragment's SPI or ports, and refused/unrepresentable output publishes no
new confirmation. Synthetic UDP and rebuilt IPv6 lengths are checked against
the actual protocol fields before allocation or narrowing. This preserves the
existing continuation view; it does not claim complete original-fragment
retention or resolve inherently ambiguous reordered fragment-ID reuse.

Hunter ICV size now follows the recorded strict precedence and signed-decimal
domain, with exact canonical environment binding and explicit zero preserved.
The owned runtime candidate carries the selected ICV value and boolean mode;
projection no longer re-reads the shared global normalizer. Local startup
ESP diagnostics report only configured mode, ICV policy/value, units and scope.
Unowned legacy configuration remains unavailable rather than being guessed from
globals. These diagnostics establish neither decoding success nor cryptographic
integrity and introduce no telemetry wire field.

Regression coverage exercises source/node/epoch/domain/file/interface identity,
ordered VLANs, VNI and directed tunnel/inner endpoints, same-association
continuation and expiry without cache-hit renewal, fragment-ID/SPI collisions,
rejected initial replacement, exact continuation bytes, retained-prefix ownership
and protocol-length boundaries. Hunter configuration tests cover all seven
builders, canonical environment precedence, native/quoted values, invalid types
and overflow, explicit-zero overrides, no mutation on bad flag spelling and
rejection before debug/store/capture effects. Broader configuration diagnostics,
protocol scope propagation, aggregate cache limits and transformation/raw-original
rows remain open; no parent row is checked off by these partial increments.

The ESP increment passes
`make GOFLAGS=-overlay=<draft-excluding-overlay> test build-matrix verify-no-li`.
The affected `all,li` race suite passes across hunt configuration, hunter owners,
capture, pipeline adapters, email, VoIP and processor local sources. The focused
ESP diagnostic ownership tests pass ten race repetitions; the complete shared
capture race suite also passes independently. No CUDA execution is claimed.

`make manual-check manual` passes 47 helper checks and builds every configured
edition. German and Catalan each translate all 6,309 current messages. The changed
hunter guidance and configuration reference were visually reviewed in English,
German and Catalan. No dependency, wire/schema, signing input or persisted-format
changes are included. The broad parent rows remain open: 161 checked, 130 open.

### Raw-packet spool configuration compatibility decision

Resolve `hunter.packets.spool.{max_bytes,max_record_bytes,max_read_bytes,max_age,max_records,max_loss_ranges}`
from the corresponding exact `LIPPYCAT_HUNTER_PACKETS_SPOOL_*` environment leaf,
normalized file aliases and existing defaults, without new flags. Byte counts
retain uint64 where the existing field does; metadata counts use checked platform
integers. Reject bool/fraction/null/negative-to-unsigned coercion. Age follows the
strict event-spool nonnegative duration contract, including rejection of negative
zero and nonzero subnanosecond values that would become zero.

Preserve existing sentinels: max_bytes and max_age default/zero are unlimited;
max_record_bytes zero selects 4 MiB (supported range 1 byte through 32 MiB);
max_read_bytes zero selects max(16 MiB, effective record size), with its existing
record-size lower bound and 128 MiB ceiling. Metadata record/loss-range counts
zero select 4096 and retain the existing effective 1..65536 range. Pure resource
validation runs before debug, shared-policy/store ownership or retry side effects.
Explicit spool resource controls in best-effort mode fail as inapplicable rather
than being ignored, including explicit zero. Existing omitted best-effort settings
remain valid. Durable storage formats, signing, expiry and receipt rules do not
change.

### Original/analysis packet-view compatibility decision

Introduce independently negotiated raw `packet_view_profile`: omitted/zero is
legacy representation and `1` supports a physical original plus a versioned typed
transformation recipe. Offers/selections belong to hunter and processor
registration, reliable and relay opens, stream readiness and packet subscriptions;
freeze the selection with the actual route/registration generation. A legacy
zero offer receives no new selection field. Reject unknown values, wider-than-offer
selections and post-readiness changes. A route unable to preserve profile 1 must
visibly refuse products requiring it; reliable custody remains pending. Never
replace stored bytes or regenerate their recipe under current configuration.

A present `CapturedPacket.packet_view_recipe` (field 18) selects profile 1 for
that packet, including version 1 with zero steps for a deliberately opaque view.
Existing packet data, link, captured/original lengths, timestamp and interface
then describe the physical nonfragment observation. Nil recipe retains historical
legacy interpretation. Recipe version 1 contains at most the existing 16-layer
encapsulation bound, using typed VXLAN extraction and ESP-NULL rewrite steps
with only required protocol and inner-length decisions. No arbitrary derived
byte blob, second source identity, authorization or clock is added. Replay
validates actual outer framing and lengths at every step, independent of ambient
ESP configuration or confirmation traffic omitted by sender selection. Malformed
supplied recipes fail the complete packet; they cannot fall back to a partially
decoded semantic view.

Local capture/envelopes retain explicit original and analysis representations.
Matching, enrichment, protocol analysis and existing LI/learned-media tuple checks
use only the verified analysis view; raw custody, relay and forensic output retain
the physical original and immutable recipe. Derivation is an observational claim,
not task/capture authority, and cannot bypass existing signature/current-policy
checks. Bounded decoding precedes nested decoder traversal; unsupported or
exhausted views remain opaque to semantic matching.

New negotiation fields are data ReliablePacketMessage 11, ReliablePacketControl 7,
RelayPacketMessage 6, StreamControl 6 and SubscribeRequest 6; management
HunterRegistration 9, RegistrationResponse 16, ProcessorRegistration 7 and
ProcessorRegistrationResponse 13. The new content participates naturally in the
existing deterministic batch digest, without changing receipt versions, signing
prefixes or committed legacy records. Fragment-reconstructed products retain
explicit legacy behavior until their full contributor originals/mappings exist;
a completing frame is never relabeled as the original of a datagram. The broader
fragment-original requirement remains open.

### Temporary offline packet-view storage compatibility decision

Original packet bytes and bounded transformation recipes are stored separately
from analysis metadata. Completed compact rows append the recipe in minor 9;
the declaration-order oracle becomes version 9. These temporary datasets reject
other versions and have no persistent migration contract. OriginalRecord itself
is an in-memory owner excluded from the oracle codec. Summaries retain only a
detached recipe, while raw locators and export metadata identify physical bytes.
Detail materialization replays the recipe without live configuration or caches.
Offline ordering scratch formats are versioned with the same explicit distinction.

Offline ordering scratch advances to version 3: raw keys grow from 64 to 256
bytes, locator keys from 192 to 384 bytes. Old/future versions are rejected.
OriginalLocator references physical backing; the existing Locator continues to
reference analysis bytes until the dataset/export boundary explicitly selects
physical bytes. Replay validates both locators and the recipe before publishing
an analysis view. Paired reads remain within the existing locator-count limit;
read scratch and retained input payload account for both representations.

### Verified original packet-view and raw-spool implementation increment

Nonfragment capture now owns physical observations separately from bounded
analysis views. The same typed recipe crosses live hunter, tap/native source,
processor, reliable custody, relay, subscriber, PCAP and offline paths. Central
analysis, LI tuple revalidation, learned-media validation and local SMS analysis
use verified analysis packets. Unsupported or exhausted views retain forensic
bytes and validated outer IP facts while blocking semantic matching and sender
metadata rescue. Ordinary transport decode stops before application decoding,
retaining dedicated protocol reservation ownership.

Offline external/heap/direct ordering, progressive base/completed revisions,
stateless detail and raw export preserve physical bytes and metadata. Recipe
codecs enforce version/kind/step-count bounds before allocation; malformed
CRC-valid records cannot partially publish a result. Queue retention recognizes
immutable originals and semantic fences. ESP rewriting followed by extraction
compacts its retained derived extent so payload accounting covers the actual
allocation.

Raw-packet spool settings now reject malformed types, overflow, invalid effective
limits and explicit best-effort controls before persistent ownership, preserving
capture/security validation priority. No signing, expiry, cryptographic or receipt
bound is weakened. This increment does not complete fragment-contributor original
preservation or producer-wide accounting across all queues; those parent rows
remain open. Current checklist: 165 checked and 127 open.

Qualification: `make test build-matrix verify-no-li` passes using a HEAD overlay
for the two unrelated event-schema working drafts. Every supported non-CUDA
partition builds and vets; non-LI exclusion is verified against an LI reference.
The affected race checks cover full capture, packet-view engine, offline/TUI,
email and VoIP suites, plus repeated source/codec, negotiation, reliable replay,
central/native integration, opaque selection and startup preflight regressions.
The existing vendored netmask fix passes race tests for portable byte-order
vectors and actual-interface directed broadcast acceptance/unicast rejection.

`make manual-check manual` passes, including Catalan and German catalogs; changed
hunt/configuration guidance was reviewed in all rendered editions. CUDA execution
is not claimed. Both unrelated event-schema drafts remain untouched and excluded
from the implementation commit.

### Detector observation-clock compatibility decision

Detector retention uses one owned, injectable high-water observation clock across
detection results, flows and SIP endpoint pairs. Live owners sample their supplied
current-time function, preserving Go monotonic time where present. Replay owners
start without wall time and advance only with supplied capture timestamps,
including records that yield no protocol classification. Backward observations
cannot lower the clock or revive expired state. Expiry is inclusive at the
deadline and checked before lookup or activity refresh. Bounded maintenance uses
the same clock; replay creates no wall-clock cleanup workers. Detector-owned
state-machine helpers accept that clock as well. Existing limits, TTL durations,
pressure policies and observational snapshots remain unchanged. Eviction duration
measurements continue to use wall monotonic elapsed time.

Offline indexing owns a fresh replay detector per pass and advances it before
packet classification. It never reconfigures the shared live detector. The
default offline analysis-profile label advances to identify changed retention
semantics; explicit caller-supplied labels remain caller-owned. Authorization,
transport deadlines and reconnect scheduling retain their existing clocks.

### Strict hunter shared event-analysis control compatibility decision

The next increment types the existing hunter inventory, DHCP/NTP association,
SSH admission and shared DNS notice controls before debug listeners or runtime
owners start. Existing shared readers in other command roles remain unchanged.
Changed CLI flags take precedence over exact full-key `LIPPYCAT_EVENTS_*`
environment variables, normalized selected YAML, then established defaults.
The root `events` and `hunter.events` file mappings remain aliases only.

| YAML key | Existing CLI flag | Default |
| --- | --- | --- |
| `events.inventory.local_cidrs` | `--inventory-local-cidrs` | empty list: all eligible subjects |
| `events.inventory.max_entries` | `--inventory-max-entries` | `16384` |
| `events.inventory.max_entries_per_scope` | `--inventory-scope-max-entries` | `4096` |
| `events.inventory.max_bytes` | `--inventory-max-bytes` | `8388608` bytes |
| `events.inventory.max_bytes_per_scope` | `--inventory-scope-max-bytes` | `2097152` bytes |
| `events.inventory.retention` | `--inventory-retention` | `24h` |
| `events.dhcp.max_entries` | `--dhcp-association-max-entries` | `4096` |
| `events.dhcp.max_bytes` | `--dhcp-association-max-bytes` | `4194304` bytes |
| `events.dhcp.timeout` | `--dhcp-association-timeout` | `2m` |
| `events.ntp.max_entries` | `--ntp-association-max-entries` | `4096` |
| `events.ntp.max_bytes` | `--ntp-association-max-bytes` | `4194304` bytes |
| `events.ntp.timeout` | `--ntp-association-timeout` | `30s` |
| `events.ssh.max_flows` | `--ssh-analysis-max-flows` | `1024` |
| `events.ssh.max_bytes` | `--ssh-analysis-max-bytes` | `33554432` bytes |
| `events.dns.ports` | `--dns-analysis-ports` | `["53", "5353"]` |
| `events.dns.threshold` | `--dns-notice-threshold` | `0.7` |
| `events.dns.debounce` | `--dns-notice-debounce` | `5m` |
| `events.dns.max_domains` | `--dns-notice-max-domains` | `5000` |
| `events.dns.max_subdomains` | `--dns-notice-max-subdomains` | `100` |
| `events.dns.max_source_ips` | `--dns-notice-max-source-ips` | `64` |
| `events.dns.retention` | `--dns-notice-retention` | `1h` |

Counts and byte limits require positive native integers or ASCII decimal digit
text, bounded by their existing `int` or `int64` fields. No zero/unlimited
sentinel is introduced. Preserve the existing DNS source-evidence ceiling of
4096 and inventory per-scope limits no greater than their global limits.
Durations require positive Go duration strings; DNS debounce alone retains
explicit zero, including native YAML integer zero. Reject negative spellings,
null, fractional/bare numeric durations and nonzero text rounded to zero.
Threshold accepts finite native numeric values or floating-point text in
`[0,1]`, including the existing zero threshold; malformed text and booleans
cannot become zero or one. Native lists require strings; CLI and exact
environment list values use CSV. Explicit empty CIDR lists retain all eligible
subjects, while malformed CIDR values must never become an unrestricted list.
DNS analysis ports require a nonempty list of decimal ports in `1..65535`.

Retain existing DNS threshold/debounce and port file/configuration fallbacks
only when the canonical setting is absent, checking the selected fallback's
native type. Valid higher-priority values override malformed lower-priority
values. No additional alias or environment spelling is introduced. Dedicated
`hunt dns` retains its established capture/parser port selection: an explicit
shared analysis-port list must agree with the dedicated DNS port set or fail
with a key-only conflict error, rather than being silently ignored or broadening
capture. Existing strict boolean projection remains authoritative. All resolved
controls are copied into one owned event policy and validated before optional
debug setup, independently of whether the selected mode currently emits events.
No wire, durable format, observation schema, correlation algorithm or resource
accounting behavior changes in this increment.

The offline continuation-label cache follows the same high-water timeline and
inclusive deadline. A failed expired lookup removes the prior label before the
converter can refresh a continuation. Directly observed SIP remains fresh
classification evidence; a stale continuation cannot recreate an expired label.

### Hunter forwarding queue payload compatibility decision

Add functional `hunter.forwarding_payload_bytes` and the exact
`LIPPYCAT_HUNTER_FORWARDING_PAYLOAD_BYTES` environment variable, without a new
flag. Environment precedes selected YAML and the established 64 MiB capture-byte
envelope reused as a resource default for this independent scope. Explicit
counts require positive unsigned decimal integers through uint64; malformed,
null, zero and overflowing requests fail before startup effects. Typed zero
selects the default. The existing `capture_payload_bytes` setting remains an
input-only limit with its established regular/SIP share.

One hunter-lifetime forwarding queue pool spans capture admission and queued
input, merger/output, synchronous collector, current batch, reconnect-persistent
memory batches and the dequeued sender. Shared original/analysis backing arrays
are counted once while any queue owner retains them; independently allocated
representations consume their own bytes. Queue reservations transfer or release
on every admission, selection, overflow, transport and shutdown outcome. Reconnect
does not reset the pool. Independently bounded protocol/parser retention and
serialization, encryption and durable read/write scratch remain separate scopes;
this does not complete the broader producer-wide all-owner reservation contract.
Preserve durable commit-before-retirement, spool/read limits, policy revalidation,
SIP scheduling and exact packet-loss meanings. This is a resource limit, not an
RSS or performance qualification.

Compact completion manifests identify this analyzer behavior as version 3
(previously version 2 identified isolated SIP capacity). This is a behavioral
identity change only: temporary disk schema, normalization and decoder versions
are unchanged. Production frozen offline profiles use watch-eventanalysis-v2,
while shared live defaults retain watch-eventanalysis-v1.

### Verified event controls, detector clocks and hunter queue ownership increment

The checked hunter path now resolves every existing shared event-analysis
nonboolean control without weak coercion and validates its owned policy before
debug startup. Explicit higher-priority values override malformed lower leaves;
empty CIDR lists retain their established all-subject behavior. Strict integer
flags forward canonical decimal text to pflag, so leading zeroes cannot introduce
octal interpretation. The truthful empty-list help annotation is included in the
reviewed command-help snapshots. Other command roles' shared readers retain their
existing behavior; the broader cross-role typing rows remain open.

Offline detector and continuation retention now follows one high-water observation
clock per analysis pass. Exact deadlines expire before lookup/refresh, backward
observations cannot revive state, and replay starts no wall-clock maintenance
workers. Independent live owners use injected current time. Default offline
analysis profiles advance to `watch-eventanalysis-v2`; the compact analyzer
behavior tag advances to `3`, without changing disk/schema versions or the
canonical network-event revision. Explicit profile labels remain caller-owned.

The new hunter-lifetime queue payload pool deduplicates overlapping active byte
spans through disjoint canonical roots. Old leases redirect safely across bridge
merges and retain expanded bounds until the final reference is released; no
historical registry remains. Source admission, collection and batches hold
independent references to shared storage. Full-packet RADIUS copies are included;
parsed protocol metadata and private parser/call-buffer owners remain separate.
Reconnect preserves queued ownership. All producer/sender joins precede final
queue cleanup, and raw abandoned capture records are kept distinct from selected
packet-product retirement units.

Best-effort disk replay reserves conservative credit of three times its encoded
record payload length before bounded decoding, then transfers to exact retained
arrays. Temporary pressure changes neither record nor sidecar; an impossible
credit explicitly settles a known counted resource refusal, including a
metadata-heavy record whose exact raw arrays alone would fit. The existing 10 MiB
serialized bound is checked before marshal/read allocation. File-close errors on
deferred reads remain visible. Durable receipt/custody and raw spool limits are
unchanged. Legacy fragment-derived analysis copies its exact retained extent
before quota admission, without presenting a completing fragment as an original.

Native tap/local-source forwarding byte ownership still needs equivalent wiring
before the broad merger/output/collector parent row can close. Full fragment
contributor preservation and producer-wide parser/metadata ownership also remain
open; this increment does not replace those requirements with a queue-only or
RSS acceptance claim.


Final qualification for this increment: `make test build-matrix verify-no-li`
passes with a HEAD overlay for the two unrelated event-schema working drafts.
Every supported non-CUDA partition builds and vets; non-LI exclusion is verified
against the LI reference. The final affected race suites pass for capture,
hunter, forwarding, disk overflow and payload-budget ownership. Strict command
resolution, detector/signature clocks, pipeline adapters and actual offline
indexing regressions also pass their targeted race checks. The abandoned drain
marker regression passes 100 race-enabled repeats: cleanup releases retained
payload without falsely acknowledging processing, and the waiting drain returns
cancellation.

`make manual-check manual` passes with all 6319 current messages translated in
each Catalan and German catalog. Changed clock, export, configuration and queue
budget guidance was reviewed in the rendered English, Catalan and German
editions. CUDA execution is not claimed. No dependency or wire revision changes
are introduced. Both unrelated event-schema drafts remain untouched and excluded
from this implementation commit. Current checklist: 169 checked and 127 open.


### Native tap queue payload compatibility decision

Extend the existing hunter queue-ownership model to the native local source.
Introduce functional `tap.forwarding_payload_bytes` and exact
`LIPPYCAT_TAP_FORWARDING_PAYLOAD_BYTES`, with environment preceding selected YAML,
positive decimal uint64 values and no new flag. Explicit zero/null/malformed
values fail before runtime effects; typed zero retains the 64 MiB resource
default. The independent input-only `tap.capture_payload_bytes` limit remains.
One local-source-lifetime pool must cover admitted capture input, merger/output,
detection worker queues, synchronous collection, current batch, published local
batches and processing handoff, deduplicating shared original/analysis arrays.
Release through rejected selection, queue refusal, cancellation, processor
completion and final joined cleanup. Preserve lifecycle completion semantics:
abandoning work cannot acknowledge a processing barrier. Parser retention,
processor-owned downstream outputs, metadata and encoding scratch remain
independently owned; this resource limit is not a process RSS acceptance gate.
No wire, storage or schema format change is required.


### Timestamp-less source-order replay compatibility decision

Finite source-order offline capture synthesizes an effective analysis timestamp
for PCAPNG records explicitly marked `TimestampMissing`, using the pass
capture-time high-water or Go zero time before any timed record. `OriginalCapture`
and original packet-view capture metadata retain the physical missing timestamp;
`Context.TimestampMissing` remains the explicit synthetic-time provenance marker.
Timed zero and backward timestamps remain original facts and are never inferred
missing. Shared pass time spans file arguments and resets on a fresh pass.
Timestamp-ordered/indexed reader behavior is unchanged. No wire or storage schema
change is required.


Finite tap queue admission must not wait on a raw backlog that only the waiting
semantic worker can consume. Use one end-to-end raw-record permit, retained from
raw admission through synchronous consumption. Flush partial selected batches
before byte waits. Re-evaluate the union of a dependent output and the currently
pinned raw record whenever that owner changes. If those simultaneously retained
arrays cannot fit the configured allowance, terminate the finite source with an
explicit resource error and publish its previously selected partial batch before induced cancellation, preserving that prefix, rather
than hanging or silently counting temporary pressure as capture loss. Live
admission retains bounded refusal behavior. This scheduling change introduces
no additional allowance, arbitrary headroom partition or minimum setting.
Native local normalization retains immutable packet storage and metadata without
round-tripping packet arrays through transport protobufs; queue-only RADIUS packet
storage may alias that immutable view while parser-owned observations remain
independent.


### Verified native queue ownership and synthetic-time increment

The native local source now owns one forwarding payload pool across its capture
buffer generations, detection worker channels, synchronous raw consumers,
incomplete batches, published batches and dequeued processor handoff. Processing
completion releases a captured ownership list even when policy trimming removes
visible envelopes. Cancellation retires queued ownership separately from lifecycle
callbacks; already dequeued consumers retain their leases. Successful EOF leaves
published ownership attached to batches until their consumer finishes. Closed
channel and repeated cleanup paths terminate without falsely acknowledging an
abandoned processing barrier.

Finite input keeps one admitted raw record through synchronous consumption.
Pending raw admission is not published as a pinned owner before its real byte
reservation. Derived admission measures the actual canonical extents retained by
the live raw lease, including redirected expanded roots, and rechecks after owner
changes. Pool-release and completed-append notifications prevent missed partial
flushes without relying on a batch timer. An impossible simultaneous raw/derived
extent returns a terminal resource error; previously selected partial batches are
published before induced cancellation. Transient capacity waits add no capture
loss. Native normalization preserves immutable array sharing, exact source facts,
owned learned evidence and TLS annotations, nonterminal metadata suppression and
RADIUS validation/authority separation.

The source-order PCAPNG cursor now gives explicitly timestamp-less records an
effective per-pass high-water timestamp, or zero before the first timed record.
Physical original capture metadata stays missing, with its explicit provenance
marker. Tests distinguish actual timed zero from missing time, cover both byte
orders, backward timed records, cross-argument carry and fresh-pass reset. Sorted
and indexed reader behavior remains unchanged.

The broad merger/output/collector and producer-wide accounting requirements stay
open: independently retained decoder/parser state and temporary protobuf carrier
arrays still need their aggregate ownership completed. The new native queue leaf
credits retained queue backing arrays only, without claiming all-owner or process
RSS bounds. Fragment contributor preservation and the wider replay requirements
also remain open.


Qualification: `make test build-matrix verify-no-li` passes with a HEAD overlay
for the two unrelated event-schema working drafts. Supported non-CUDA binaries
build, all supported package partitions compile and vet, and the non-LI exclusion
check passes against its LI reference. Full affected race checks pass for capture,
processor, native source, pipeline/adapters, payload accounting and tap commands.
Final source/pipeline/pool checks include the partial-prefix correction; its
resource-error regression passes 30 race-enabled repeats. Canonical-root union,
holder changes and delayed collector publication also pass 30 repeated race
checks. Strict tap configuration and the actual native source/processor/PCAP test
pass ten race-enabled repetitions. The latter uses one packet of byte capacity,
four input records, a large batch and a one-hour timer, and verifies exact output
bytes/timestamps, zero drops and zero final queue reservations. Missing-time replay
regressions pass 20 repeated race checks in both byte orders.

`make manual-check manual` passes: all 6323 current messages are translated in
Catalan and German. Rendered English, Catalan and German queue configuration,
resource-error and synthetic-time guidance is reviewed. No dependency, wire or
storage revision changes are introduced; CUDA execution is not claimed. The two
unrelated event-schema drafts are unchanged and excluded from this commit.
Current checklist: 172 checked and 127 open.


### Native local metadata-carrier compatibility decision

Synchronous local capture metadata carriers may borrow immutable original or
analysis packet storage instead of copying full packet arrays through a
transport protobuf. Preserve physical capture fields and recipe representation,
recipe/data validation, timestamp representability, RADIUS provenance checks,
metadata suppression and owned annotation/evidence behavior. External transport
encoding retains independent owned packet copies. Temporary transform/decoder
validation scratch remains separate from retained carrier ownership. No format,
profile, wire, configuration or default changes are introduced by this refactor.


### Strict native source resource compatibility decision

Resolve existing tap packet/SIP capacities, batch size and batch timeout through
changed decimal CLI flags, canonical environment, native selected YAML and
existing defaults in that order. Preserve SIP zero as automatic matching; reject
explicit zero for positive capacities and timeout, malformed native types,
negative counts, duration multiplication overflow and unrepresentable aggregate
allocations before debug, capture or managed processor storage. Retain the shared
`pcap_buffer_size` signed nonpositive default sentinel and signed 32-bit positive
backend bound; do not invent a tap-specific kernel alias. No new flag or resource
ceiling is introduced. Pure native-source normalization preserves typed-zero
defaults, rejects negative capacities/cache size/timeouts and checks allocation
arithmetic. A checked constructor returns errors before allocation; the legacy
pointer-only constructor returns an inert error owner whose Start reports the
same error before runtime effects. Invalid-owner Batches closes without work.

### Capture-owned detector and DNS clock compatibility decision

Actual hunter and tap capture owners use independent protocol detectors and DNS
analyzers on an owned observation clock: monotonic current time for live capture,
per-pass capture-time high-water for file input. Advance before raw-record demand,
selection and classification, including unrelated observations. Reconnect retains
the capture owner; a fresh pass receives fresh state. Replay starts no wall-clock
maintenance workers. DNS evidence expires inclusively before lookup or refresh on
the same clock; live maintenance uses that clock too. Existing global detector
constructors remain compatibility surfaces, while these production owners use
explicit construction. Physical observation timestamps, authorization validity,
credential expiry and transport pacing remain separate. No wire/storage revision
or new correlation permission is introduced. Call-selection cache retention
remains an explicit separate clock gap until its own wiring is completed.


The replay high-water is over valid effective observations, including the explicit
synthetic zero used for an initial timestamp-less record. That zero establishes
the retention timeline: a subsequently timed record before Go year 1 remains a
physical/effective backward timestamp, cannot rewind expiry, and a following
missing timestamp uses the established zero. If a pre-year-1 timed record comes
first, its negative timestamp establishes the timeline normally. Physical time
availability remains in `Context.TimestampMissing` and original capture metadata;
local `ObservationTimeKnown` identifies an assigned effective retention time,
not proof that the physical source supplied a timestamp. This correction avoids
inventing a stateless-before-first-timed policy or suppressing valid untimed
protocol processing.


### Verified native carriers, resource preflight and capture clocks increment

Native synchronous metadata carriers now borrow immutable original or analysis
arrays through a checked local adapter. Real transport exports still own their
packet copies. Recipe/data matching, physical capture fields, timestamp bounds,
RADIUS provenance, opaque-view metadata suppression and owned evidence/TLS
annotations share the same validation path. Tests assert pointer identity and one
queue allocation in the local collector while transport output remains independent.
Transform/provenance decoder scratch and separately retained metadata remain
outside this carrier-only ownership improvement.

Tap resource flags retain their existing names, int surfaces and help snapshots,
with decimal lexical validation before mutation. Canonical environment overrides
native selected YAML; changed CLI overrides both. SIP zero remains automatic;
positive packet/batch/timeout controls reject explicit zero. Kernel nonpositive
sentinels remain intact. Pure source normalization checks negative capacities,
cache size, timeout and native allocation products before constructor allocation
or managed processor stores. Legacy pointer-only constructors return dormant,
closed-batch error owners and report the exact checked error at Start. Invalid
RADIUS initialization is now returned through the checked constructor too. The
established detector-validation priority remains ahead of tap resource refusal.

Actual hunter/tap application filters now own their protocol detectors; edge DNS
analyzers share the capture clock. Replay advances in consumer order, using local
per-record high-water stamps that include prior BPF-excluded records. The final
clock snapshot is recorded by the reader, then applied only after input drains
and before protocol finalization, including event-only hunters. No reader-ahead
callback advances an older queued observation. Live owners sample monotonic
current time and replay starts no maintenance worker for these owners. DNS expiry
is inclusive in the owned analyzer without changing legacy parallel callers.
Runtime clock callbacks/options are excluded from serialized configuration and
policy fingerprints; packet provenance additions are local-only.

The initial synthetic-zero correction is covered with representable pre-year-1
timestamps: zero participates only when an actual earlier missing-time observation
used it, and a timed negative record arriving first establishes negative time
normally. Original capture facts and missing-time markers remain exact. These
changes do not complete the broad clock or all-owner accounting parents.
Call-selection cache wall-clock/lookup expiry, its stale order descriptors under
repeated deletion, processor global enrichment, SIP worker/derived-result metadata
and aggregate SMTP evidence/preview ownership remain concrete follow-up gaps.


Qualification: final `make test build-matrix verify-no-li` passes with a HEAD
overlay for the two unrelated event-schema working drafts. Every supported
non-CUDA binary and package partition builds/vets; non-LI exclusion passes against
its LI reference. Broad affected race checks pass for processor/hunter/source,
forwarding/capture managers, capture, DNS/detector/signatures, pipeline adapters
and tap commands. After the final synthetic-zero correction, complete capture,
source, forwarding and tap race suites pass again. Strict resource and checked
constructor regressions pass ten repetitions; checked export/carrier parity and
owned clock/EOF regressions pass repeated race checks. The new pre-year-1 and
ordered EOF handoff cases pass 20 repetitions. CLI help snapshots pass unchanged
with LI and without LI.

`make manual-check manual` passes with all 6325 current messages translated in
Catalan and German. Rendered configuration, capture-clock and corrected
synthetic-zero guidance is reviewed in English, Catalan and German. No dependency,
wire, storage or schema revision changes are introduced. CUDA execution is not
claimed. Both unrelated event-schema drafts remain unchanged and excluded from
the commit. Current checklist: 176 checked and 127 open.


### Call-selection cache retention compatibility decision

Retain the existing five-minute selection-cache TTL and configured entry
capacity. Replace stale FIFO descriptors with exactly one indexed list node per
live entry; deletion, expiry and eviction unlink it and release references.
Stored and returned call keys, IDs and selection proofs must be independently
owned. Resolve expiry inclusively before load, store, refresh and capacity
admission on the source-owned observation clock. Replay retains no wall-clock
janitor and uses ordered raw-record and final-observation progress; standalone
sources select live/replay clocks from their input mode and an explicit prestart
clock replacement rebinds the cache before capture. Expired inherited proof may
not merge into a fresh direct match; filter incarnation and revocation semantics
remain intact. No TTL/default, wire, storage or authorization format changes.


### Shared SIP retained ownership compatibility decision

Introduce independent functional SIP payload and metadata resource allowances:
`voip.sip_retained_payload_bytes` (64 MiB operational default) and
`voip.sip_retained_metadata_bytes` (16 MiB operational default), with exact
`LIPPYCAT_VOIP_SIP_RETAINED_PAYLOAD_BYTES` and
`LIPPYCAT_VOIP_SIP_RETAINED_METADATA_BYTES` environment values before selected
native YAML. Explicit values are positive decimal uint64 counts; typed zero
selects defaults. No new flags or performance/RSS acceptance gates are introduced.
The existing process-allocation alert/GC `TCPMemoryLimit`, stream counts, queue
counts and downstream forwarding quota remain independent scopes.

A producer-owned two-axis reservation owner spans native active reassembly pages,
SG copies, sequence/provenance descriptors, queued/read-ahead/parser buffers,
parsed message/result copies, synthetic packet buffers, topology attachments and
asynchronous SIP sink/SMS handoff. Reuse one owner across domains, directions,
shards, rearm and policy generations; only actual capture-lifetime replacement
creates a new owner. Preflight allocations and replacement growth before copying;
refuse with explicit resource outcomes rather than blocking under assembly/parser
locks. Comparison authority release does not imply reader payload release.
Claims and retained lease handles account for their own metadata. A local sourced
handler lease API permits asynchronous retain/transfer until the final consumer
finishes. Native page callbacks use nonblocking reserve/release on the same
owner. Unsupported opaque attachment ownership must fail explicitly on bounded
production paths, not be silently exempted or measured only after allocation.
No wire, storage, signature, authorization or correlation format changes.


### Processor-owned enrichment retention compatibility decision

Replace process-global enrichment with a processor-owned scoped detector set.
Native correlation uses exact observation scope; remote correlation uses known
source/session/epoch, interface/domain and encapsulation facts without inventing
missing physical provenance. Live and historical owners remain separate. Shared
flow, result-cache and SIP-pair count allowances apply across children; refuse new
retention when a shared allowance is full without flushing sibling state. Release
charges on expiry, clear and close. Bound scope descriptors by the checked sum of
existing count limits plus one in-flight scope, removing empty children. One
central maintenance worker ages live children; replay clocks advance only in
processing order. Shutdown closes only the owning processor's resources. Legacy
unknown epochs use local stream ownership without advertising a physical epoch.
No wire changes or new performance acceptance gates are introduced.


### SIP selection retention lifetime decision

Precharge sticky selection keys and independently replaceable predicate proofs
before allocating their maps or strings. Retain existing tap selection and proof
lifetimes across policy parser restarts, checking current authority on reuse.
Their reservations survive the same boundary; parser shutdown alone must not
release retained capture state. Final capture retirement releases these owners.
Reservation refusal preserves independently valid prior selection and does not
replace proof state. No filter-incarnation, revocation or call-correlation format
changes are introduced.


### Capture-owned cache, processor enrichment and SIP handoff increment

The call-selection cache now owns one indexed FIFO node per live entry, detaches
keys/IDs/proofs, expires inclusively before lookup or refresh, and follows the
capture-owned live/replay clock. Repeated delete/reinsert no longer accumulates
stale order descriptors. Raw and excluded-record EOF progress prune replay state
without a wall-clock janitor.

Processor enrichment owns scoped detector state instead of sharing the global
detector. Aggregate flow/cache/SIP-pair allowances span scope children; full
admission preserves valid siblings, empty children retire, and one processor's
shutdown cannot stop another's state. Native identity and known wire facts define
correlation, with separate live/historical clocks. Reliable replay applies
accepted opaque observations and checked negative/zero high-water timestamps.
Unavailable wire file/section facts and remote BPF-excluded progress remain
unavailable rather than fabricated.

SIP parser/handoff reservations now cover active native pages, SG copies and
provenance, retained comparisons/readers, parser growth, framed results, synthetic
packets, registry attachments and queued sink/native-source delivery. A reusable
flat replay reader removes retained bufio-reader chains during repeated embedded
CR recovery. Parsed and encoded metadata retain their leases independently of
comparison authority, worker completion, registry replacement and stream close.
CallTracker and processor call keys have independent lifetime reservations;
BufferManager drains retain parsed results until callbacks finish. Sticky
selection keys/proofs remain charged through tap policy parser restarts and
release only at final capture retirement. Retiring queued TCP injection releases
memory without acknowledging an unprocessed terminal call.

Strict decimal resource settings resolve before startup side effects. Finite
source tests exercise both resource axes through actual PCAP input, deliver the
accepted prefix, return the exact resource error and release every tested charge.
The combined paused-replay authorization test holds actual queued SIP while only
the independent signed-lease clock reaches its deadline; current predicate proof
and backward capture time cannot revive permission. Existing retained-conflict
and independent-axis refusal tests substantiate the two checked test rows.

The broad clock and producer-wide accounting rows remain open. Concrete remaining
accounting work includes SMS controller/assembler internals, per-envelope
authorization/proof copies, persistent SDP endpoint associations and arbitrary
decoder trees, alongside the previously recorded SMTP/other protocol owners.
The parser/handoff controls are not a claim to cap every capture allocation or
process RSS; existing independent resource limits remain enforced.

Qualification: the full test suite, supported build matrix/vet partitions and
non-LI implementation exclusion check pass. Affected capture, detector, pipeline,
processor, hunter, SIP/VoIP and command packages passed race checks; the forwarding
package passed again after correcting the test peer to return normal completion
on client EOF. The formerly intermittent durable-admission test also passed 20
race repetitions. Manual checks and all language builds pass, with 6,327 current
messages translated in each Catalan and German catalog; affected rendered
paragraphs were reviewed. Validation used HEAD overlays for unrelated local event
schema drafts, which remain untouched and excluded from this increment. No wire,
storage-format or dependency changes are introduced. CUDA execution was not
available. The plan now has 178 checked rows and 125 open rows; broad accounting
and clock work described above remains open.


### Native SMTP parser reservation compatibility decision

Native hunter SMTP parser directions will reserve derived parser storage from
their existing `MailBufferStore` before allocating it. The current aggregate,
session and content allowances retain their values; line scratch, persistent
envelope/header/recipient state, folded-header replacement, body-preview backing
and completion handoff coexistence will consume those existing allowances.
Consequently a native session may refuse earlier than before rather than retain
uncharged parser allocations. Refusal follows the existing generation failure
path and must not publish partially admitted metadata. Release occurs after the
last synchronous callback and on reset, EOF, cancellation or integrity fencing.
Generic SMTP helper construction keeps its existing behavior; tap/general event
SMTP uses a separate parser and remains an explicit accounting gap. This slice
introduces no new configuration, wire format, storage format or performance gate.


### Native SMTP parser accounting increment

Native hunter SMTP directions now acquire parser reservations from their existing
mail-store owner before constructing a parser. Persistent envelope/header strings
and recipient arrays are detached from raw line backing. Reader line building,
parse workspace, folded-header replacement, explicit body-preview capacities and
completion conversion are preflighted, retaining old/new replacement storage and
synchronous callback storage together. Fixed regular-expression programs are
shared immutable parser configuration rather than compiled separately per stream.
Standalone helpers keep their established nil-quota behavior; native construction
requires an admitted reservation. Existing generation failure and joined worker
cleanup handle refused allocation without authorizing a partial message.

The general event SMTP parser, other mail protocols, cross-protocol producer
accounting and the remaining broad contributor/parser rows remain open. This
increment does not claim that the mail-store byte ledger bounds process RSS.


Focused qualification: concurrent incomplete recipient, folded-header, parsed
header and body states share one real mail-store aggregate allowance. Exact
aggregate exhaustion refuses one parser without evicting its sibling; EOF and
cancellation release retained state. Native processor input verifies preview
refusal without message publication, and native conflicting-overlap input keeps
an admitted callback's reservations until it returns before releasing the fenced
parser. These focused tests passed three race repetitions. Pure helper tests
verify replacement headroom, startup refusal, checked growth, metadata detachment
and UTF-8 preview parity. The full email package passed under the race detector
with `all,li` tags after final production changes. Manual checks and every language
build pass, with all 6,328 current messages translated in each Catalan and German
catalog; the affected rendered paragraphs were reviewed. No broad checklist row
is newly checked on the basis of this native-only SMTP increment.

Final repository qualification: `make test build-matrix verify-no-li` passes,
including the full integration and LI test suites, supported non-CUDA binaries,
compile-test partitions and vet. Validation used HEAD overlays for the unrelated
local event-schema drafts, which remain untouched. CUDA execution was unavailable.
No dependencies, wire formats or storage formats changed. Checklist totals remain
178 checked and 125 open; the broad remaining requirements retain their scope.


### SMS assembly and controller reservation compatibility decision

Bind native SIP-carried SMS assembly and transaction control to the capture's
existing two-axis SIP retention owner. Keep existing controller entry/byte limits,
assembler group/segment/byte limits and expiry semantics. Retained input copies,
group/part state, reference/control/decision keys, assembled output and callback
scratch must reserve before allocation. Shared-owner refusal preserves the exact
payload-versus-metadata cause and follows existing finite capture error reporting;
no partially admitted result may be published. Persistent state and callback
results have separate lifetimes, so reset or close cannot release bytes still in
an admitted delivery callback. Legacy unbound helpers retain their compatibility
API, while bound production paths must use explicit retained-result ownership.
No new settings, defaults, wire formats, storage formats or performance gates are
introduced. Other protocol owners and generic event SMTP remain separate gaps.


Follow-up inspection keeps two independent gaps concrete. Generic processor/tap
SMTP has no aggregate byte owner today: existing HTTP/DNS profile ledgers do not
apply to generic SMTP. Completing that scope needs protocol-aware connection/page
ownership, including pre-classification queued pages, plus control/parser/event
projection workspace; enabling a profile-global ledger must not filter other
protocols. No new SMTP default is claimed or introduced by this SMS increment.
Direct `forwarding.New` also still allocates batch capacity and later constructs
a ticker without its own checked boundary, despite checked CLI/hunter entry
points; a checked constructor must reject invalid direct configuration before
persistent stores or workers. Existing configuration rows retain that work.


### SIP-carried SMS retained-state increment

Native hunter UDP/TCP and tap source composition now bind default, reconfigured
and lazily reconstructed SMS controllers to the capture's shared SIP owner. Both
configuration orders preserve the binding. Assembler group/part state owns deep
copies, keyed storage and preflighted assembled outputs through explicit result
leases. Duplicate observations do not renew expiry or add persistent parts.
Expiry previews retain separate ownership; allocation refusal still retires
expired state. Legacy unbound assembly helpers preserve their existing behavior;
bound production adapters use the retained-result API.

Controller decisions, reference/control keys, queued SIP/SMS copies and index
backing have distinct claims. Table capacity remains charged after entry deletion
until reset/close or actual detachment; replacements reserve old/new coexistence.
Control-list replacement includes every cloned prior key. Delivery and rejection
clear processed vector slots before dropping their claims. Output leases remain
live through synchronous callbacks, and concurrent reset waits for delivery.
Exact shared payload/metadata refusal reaches hunter sink callbacks and tap finite
capture error reporting. Existing configured SMS limits, selection revalidation
and original processing acknowledgements remain unchanged.

Assembler and controller package suites each pass three race repetitions. Actual
hunter/tap UDP/TCP multipart paths and both binding orders pass repeated race
checks; refusal tests exhaust the selected axis after successful owner startup,
then verify exact cause, no publication and final release. Tests separately cover
shared-owner siblings, immutable copies, duplicate/expiry behavior, replacement
headroom, rejected decisions, control keys and blocked callback retirement. Full
affected races pass for SMS, SMS flow, SIP flow, VoIP packages, local source and
hunt/tap commands after final production changes. Review found no further
ownership issue. Manual checks and all editions build with all 6,329 current
messages translated in each Catalan and German catalog; rendered guidance is
reviewed. Other protocol owners, generic event SMTP and broad producer accounting
remain open; no broad checklist row is newly checked for this increment.


Final repository qualification for SMS ownership: `make test build-matrix
verify-no-li` passes, including the full integration and LI suites, supported
non-CUDA binary builds, compile-test partitions, vet and non-LI implementation
exclusion against the LI reference. Validation used HEAD overlays for the two
unrelated local event-schema drafts; they remain untouched. CUDA execution was
unavailable. No dependencies, settings, wire formats or storage formats changed.
Checklist totals remain 178 checked and 125 open.


### Checked forwarding construction compatibility decision

Introduce `forwarding.NewChecked` before batch allocation, RADIUS ownership,
disk overflow initialization or sender workers. Omitted typed batch size/timeout
resolve to the existing hunter defaults (64 packets and 100 ms); omitted slow
interval/send timeout retain their current defaults. Negative values and unsafe
allocation extents return errors. Borrowed buffer/queue zero values stay unchanged.
The source-compatible `New` delegates to the checked path and returns an inert,
terminal error-reporting owner on invalid input, with no persistent or worker
side effects. It must neither panic nor admit packets or policy mutations.
Checked production factories propagate errors before publishing a forwarding
generation or marking a connection ready. Invalid reliable sender configuration
must not be replaced with a partial fallback manager. Reliable packet producers
must report construction failure before launch. No resource defaults, wire or
storage formats, flags or performance acceptance gates are otherwise changed.


Checked-construction review also found that ordinary packet forwarding omitted
the hunter's resolved send timeout when building its configuration. Pass that
existing value to the owner, matching reliable sending and the documented
setting; zero still resolves to the existing default. No new timeout value or
acceptance requirement is introduced.


### Forwarding resource construction increment

Forwarding now normalizes omitted typed batch defaults and validates negative
counts/durations, allocation extents and aggregate queued-packet arithmetic
before allocating a batch, creating RADIUS state, opening disk overflow or
starting senders. `NewChecked` returns the error directly; source-compatible
`New` returns an inert terminal owner exposing `InitError`. Its admission and
policy APIs refuse work, its production-done signal is already closed, and
close/worker operations are safe without initialized dependencies. Existing
post-validation disk/RADIUS fallback behavior is unchanged.

Connection setup prefers the checked factory while retaining valid legacy
factories. Errors, nil owners and legacy initialization errors are rejected before
installing an owner, applying pending policy, launching capture consumption,
releasing admission or publishing readiness. Custom returned owners accompanying
an error are canceled and joined as unpublished owners. Hunter checked routes
latch the original terminal cause; missing reliable adapters no longer construct
a partial fallback. Reliable producers return synchronous construction errors
before assignment or launch, and startup preserves that cause through cleanup.
Ordinary forwarding now receives the existing resolved send timeout.

Focused constructor and connection race tests pass repeatedly, covering omitted
and positive values, negative values, overflow, absent persistent side effects,
inert compatibility APIs, failed/nil/custom-owner factories and valid backlog
parity. Hunter tests cover route/producer/startup failures before capture, original
queue custody, terminal-cause preservation and missing reliable adapters, with
negative send/slow intervals and positive timeout projection. Complete hunter
package-tree race checks pass with `all,li` tags after final production changes.
No broad configuration checklist row is newly checked: the remaining resolution,
diagnostics and other constructor surfaces retain their original scope.


Final repository qualification: `make test build-matrix verify-no-li` passes,
including full tests and LI tests, supported non-CUDA binary builds, compile-test
partitions, vet and non-LI exclusion against the LI reference. HEAD overlays
isolate the two unrelated local event-schema drafts, which remain untouched.
CUDA execution was unavailable. No manual content, dependencies, wire formats,
storage formats, flags or operational defaults changed. Checklist totals remain
178 checked and 125 open.


### Safe local configuration diagnostics compatibility decision

Keep default `show config` output as a JSON settings map, replacing known inline
credential subtrees with `[REDACTED]` before formatting and leaving the live Viper
owner unchanged. Unsupported or cyclic diagnostic values return a generic error
without invoking arbitrary formatters or echoing values. Key file paths and
public key IDs remain useful non-secret diagnostics. No credential prefix is
published.

Add opt-in `show config --effective --source live|offline` for a versioned,
whitelisted common hunter resource report. Share its setting catalog and strict
resolution with hunter startup, preserving current precedence, sentinels and
validation. Requested values retain their source units; effective values declare
resolved units, scope and active/inactive/inapplicable status. Capture backend
measurements remain explicitly unavailable before activation. A fallback Viper
value whose origin cannot be distinguished through the public API is labeled
`viper`, rather than guessed to be a file value or default. This view is local
configuration resolution, not a query of a running hunter. Protocol-specific
resources, other roles and backend measurements keep the broad diagnostics row
open. No capture/store/listener is initialized by either view, and no runtime
setting, wire format, storage format or resource default changes.


### Local resource diagnostics and credential redaction increment

Default local configuration output retains its JSON settings-map shape while
redacting inline API keys, credential leaves and malformed credential containers
before serialization. Detached snapshots preserve the live owner and mutable
backing, reject cycles/custom encoders and return value-free errors. Key paths,
public key IDs and benign similarly named settings remain visible. Cobra output
and error handling now report failures rather than printing errors as successful
configuration output.

The opt-in effective view projects 13 common hunter resource rows from a shared,
untagged catalog and strict selectors also used by startup. Requested units stay
separate from converted effective units. SIP queue inheritance, batch-queue zero,
kernel-buffer sentinels, read-timeout zero and disk byte defaults follow existing
owners. Disabled disk capacity is inactive; live backend settings are inapplicable
for offline sources. Backend measurements remain unavailable before activation.
Exact uint64 values are preserved. Explicit flag/environment origins are known;
ambiguous numeric Viper/file/default fallthrough is labeled `viper`, including
programmatic overrides atop file values. Only an actually consumed immutable
boolean file snapshot earns definite configuration provenance. Resolution neither
binds new environment keys nor mutates settings, opens capture or creates stores.

New shared/resolver and CLI-only/full show tests pass repeated race checks,
including malformed credentials, rejected formatters, selected overrides, exact
integers, sentinels, applicability and immutable diagnostics. The full hunter
command suite passes in a fresh process. Repeating that entire suite inside one
process exposes existing tests that reset global Viper without recreating
init-time flag bindings; that optional repeated suite is not claimed qualified
and no unrelated binding-test refactor is included. Real CLI-only binary smoke
checks pass for default, live and offline views with a synthetic selected file:
each prints one JSON document, redacts both credential forms and preserves the
expected queue inheritance. Manual checks and all editions build with all 6,330
current messages translated in each Catalan and German catalog; both affected
rendered chapters were reviewed in every edition. Protocol-specific resources,
other roles and runtime backend measurements keep the broad diagnostics row open.


Final repository qualification: `make test build-matrix verify-no-li` passes
with the corrected provenance expectations, including full integration and LI
tests, every supported non-CUDA binary, compile-test partitions, vet and non-LI
exclusion against the LI reference. CLI-only real-command smoke checks and both
CLI/full show race suites pass after the final provenance change. Validation uses
HEAD overlays for unrelated local event-schema drafts, which remain untouched.
CUDA execution was unavailable. No dependencies, capture defaults, wire formats
or storage formats changed. Checklist totals remain 178 checked and 125 open.


### Generic TCP framing retention compatibility decision

Add a shared generic TCP framing ledger when no dedicated HTTP or DNS profile
is selected. Its new operational default is 64 MiB per event-analysis runtime,
configurable through `events.reassembly.max_retained_bytes`; this is a functional
resource bound, not a performance acceptance gate. Dedicated profiles retain
their current limits and filtering, including internal zero-limit compatibility.
The existing 1 MiB bidirectional application envelope remains unchanged.

The ledger owns common connection descriptors, queued native pages (including
bytes received before protocol classification), framing buffer capacities,
sequence ranges, marks and owned source contexts across capture sources/scopes.
Refusal preserves admitted owners, fences incomplete continuity, and requires a
fresh SYN before a refused successor may start. Generic SSH role evidence and
protocol routing must remain intact. Source identifiers now pass the same bounded
UTF-8/context checks as dedicated framing; invalid or unreservable context cannot
silently continue a generation. Statistics expose charged bytes and reservation
refusal categories, not unique packet-loss counts or process RSS.

The effective shared policy participates in the existing analysis fingerprint.
All newly constructed analysis sessions intentionally receive a changed identity,
including dedicated profiles whose framing behavior is unchanged. Existing
pending event sessions must fail their existing identity mismatch check rather
than silently resume with altered policy; no spool format or wire migration is
introduced. Nil policy inherits the finite default; explicit zero is invalid.

This increment covers common framing only. SMTP control/parser evidence, range
ownership and MIME/file projections, generic HTTP/TLS derived state, and SSH
parser/probe projections still need their own ownership proofs. The broad
producer accounting checklist stays open. In particular, the framing default
must not be described as a complete SMTP aggregate memory bound.


### Generic TCP framing retention increment

Generic event-analysis runtimes now preflight shared connection descriptors,
queued native pages, temporary fetch copies, framing buffer capacities,
marks/ranges and their source contexts against the effective reassembly policy.
Admission is protocol-neutral and shares one ledger across sources/scopes;
HTTP/DNS completed-message profiles, including internal zero-limit profiles,
remain separate. Generic SSH still observes SYN role evidence. Its early probe
reserves fetch/start-line scratch before allocation and retains a conservative
four-context envelope for the two probes and parser halves. Already classified
connections skip that unused probe workspace. SSH packet/parser state continues
to use the independent SSH quota.

Refused connection workspace leaves admitted owners intact and requires a new
SYN for successors. Refused pages cannot later rejoin missing bytes. Terminal
paths detach framing references before releasing their charges; SMTP opaque
transitions also release abandoned common framing. Statistics expose a distinct
`ReassemblyRetention` snapshot, preserving existing HTTP/DNS statistics and
separating reservation attempts from packet-loss counts. Strict configuration
and canonical environment selection preserve full-width unsigned values, reject
malformed/zero values, and do not mutate Viper. Effective policy copies own their
storage and participate in analysis identity.

New real-packet tests cover preclassification queued pages, aggregate ownership
across sources, connection/page refusal, fresh-SYN rearming, EOF/reset/close/
expiry/conflict/gap release, and dedicated-profile isolation. The full
protocol-analysis race suite passes three repeats; the event-configuration race
suite also passes three repeats. Independent review found no remaining issue in
this framing slice. SMTP evidence/control/parser/MIME projections, generic
HTTP/TLS derived owners, association caches, and other producer allocations
remain outside its claim. Checklist totals remain 178 checked and 125 open.


Final qualification passes `make test build-matrix verify-no-li`: integration
and LI tests, every supported non-CUDA binary, compile-test partitions, vet and
non-LI implementation exclusion against the LI reference. The final SSH probe
adjustment additionally passes the entire protocol-analysis race suite three
times. Validation uses HEAD overlays for the unrelated local event-schema drafts;
their contents remain untouched. CUDA execution was unavailable. No dependency,
wire or storage format changes are included. The new generic framing default and
analysis-fingerprint compatibility consequences are documented above and in the
structured-log operations guide.


### SMTP evidence retention compatibility decision

Extend the existing generic framing ledger to own SMTP evidence capacity,
sequence-range capacity and the merged capture context retained after framing
consumes a line. This adds no setting or default: all connections and both SMTP
directions share the existing `events.reassembly.max_retained_bytes` allowance.
Keep the 1 MiB logical application/control envelope, routing and SMTP semantics.
Dedicated HTTP/DNS profile ownership stays unchanged.

Reserve replacement capacities before copying with old and new allocations
simultaneously charged. Reserve the proposed merged SMTP context before marks
are consumed; account separately for its direct context and the capture-info
context, which can come from different records when time is unavailable. Keep
evidence and context charged through synchronous event/file handoff, then detach
before releasing on transaction/server retirement, integrity loss or terminal
cleanup. Refusal fences the generation rather than dropping only a semantic
line and allowing a later false completion.

This is a dynamic SMTP evidence owner, not a full SMTP parser memory bound.
Control/parser metadata, folded headers, previews, event projection scratch and
MIME/file parsing still need explicit accounting. The effective policy schema,
analysis fingerprint, wire format and storage format do not change in this
increment; the preceding framing-policy fingerprint decision still applies.


### SMTP evidence, range and context retention increment

Generic SMTP directions now reserve exact evidence and sequence-range capacities
from the existing shared reassembly owner before appending retained wire bytes.
Range admission simulates the transfer/coalescing operation without allocation;
separate wire spans remain separate when unretained control lines create gaps.
Replacement reservations include old and new allocations during copy. Metadata
refusal rolls back provisional payload admission before either array changes.
The existing logical application/control envelope remains in force.

Each retained direction also owns a high-water capture-context envelope separate
from consumed framing marks. Merged context accounting includes both the semantic
context and the capture-info ancillary context, preserving the case where a later
record lacks a timestamp and an earlier capture record supplies it. Evidence and
context survive synchronous event/file handoff and release on transaction reset;
server authorization evidence retires with its client transaction. Opaque,
integrity and terminal cleanup detach both halves before releasing ownership.
Every retention refusal fences semantic interpretation before line consumption
or publication. Identical retransmissions acquire no additional SMTP retention.

New tests isolate evidence replacement coexistence, range-only exhaustion,
metadata rollback, preserved wire gaps, mixed capture-context referents, duplicate
stability, refusal before consumption, and bidirectional release on completion,
RSET, conflict, EOF, reset, expiry and close. The full protocol-analysis race suite
and the new focused retention suite each pass three repeats. Independent review
found no issue in the declared dynamic ownership boundary. Parser aliases,
control state, folded headers, preview backing, event projection scratch and
MIME/file decoding remain concrete follow-up work. No broad checklist row is
newly complete; totals remain 178 checked and 125 open.


Final repository qualification passes `make test build-matrix verify-no-li`,
including integration/LI tests, supported non-CUDA binaries, compile-test
partitions, vet and non-LI exclusion against the LI reference. Validation uses
HEAD overlays for unrelated local event-schema drafts, whose diff remains
unchanged. CUDA execution was unavailable. No setting, default, dependency,
analysis-policy schema, wire format or storage format changed in this increment.


### SMTP control retention compatibility decision

Charge generic event SMTP control storage to the existing shared reassembly
allowance, without changing its default, the 1 MiB logical control/application
envelope, or capture-ordered DATA/STARTTLS semantics. A bounded control constructor
reserves fixed descriptors before allocation. Partial-line/command/table backing
and decision handles retain their claims across logical deletion as appropriate;
replacement storage is precharged while its predecessor remains owned. Parser
scratch is transient and based on the actual completed line length, rather than
a worst-case 1 MiB reservation on every idle connection.

A borrowed-payload observer reuses the caller's already fetched bytes after
checking the native offered length. It preserves direction, gaps and byte order,
and avoids the existing second merged native Fetch copy. Legacy native SMTP
construction keeps its existing ownership path. Quota callbacks only touch the
ledger; a refusal returns to the runtime before it fences the generation. EOF
resolution remains separate from final release so decisions remain available to
semantic completion. Explicit close detaches state and releases claims exactly
once; successful STARTTLS remains an opaque tombstone until connection retirement.

This slice covers control-owned logical storage and bounded scratch, not Go
allocator/RSS internals, application parser aliases, previews, MIME or asynchronous
output custody. No wire/storage format or effective policy schema changes.


### SMTP control storage and borrowed observation increment

Generic event SMTP now preflights its control/session/parser/retention descriptors
and accounts partial-line capacity, command-vector capacity, map backing envelopes
and reusable DATA decision descriptors in the shared reassembly ledger. Logical
control bytes retain their existing independent 1 MiB envelope. Deleted control
entries leave their charged backing available for reuse; replacing backing holds
old and new claims through copy. Transient conversion/parser scratch is reserved
from actual complete-line length before string conversion and parsing, then
released on every result. SMTP control borrows the runtime's fetched payload and
never makes a second merged native Fetch copy on that path.

End resolves pending decisions while retaining them for EOF consumers; both
control observer APIs now reject post-End input. Explicit Close is terminal for
both constructors, detaches owned references and releases bounded claims exactly
once. This also prevents a late STARTTLS reply from closing a channel already
closed at End. Runtime cleanup releases control at every application-state clear,
including semantic completion; tests caught and corrected an earlier pointer-clear
ordering that had discarded the owner before its deferred release. Successful
STARTTLS keeps its opaque control tombstone until connection retirement.

Focused email tests cover descriptor refusal without partial construction,
borrowed-payload no-Fetch/length checks, actual-line scratch, partial-line refusal,
shared-budget isolation, map and decision reuse, AUTH continuation deletion, End
inspection and terminal Close/STARTTLS ordering. Runtime tests cover construction
refusal, repeated complete transactions, STARTTLS opacity, large-line workspace
refusal and zero ownership after terminal cleanup. Full email and protocol-analysis
race suites pass three repeats; final focused control checks also pass after the
last descriptor-reference cleanup. Independent review found no remaining issue.
Application parser aliases, folded headers, previews, MIME/file projections and
asynchronous output custody still keep broad producer accounting open. This
increment adds no configuration/default or wire/storage/schema changes; checklist
totals remain 178 checked and 125 open.


Repository qualification for the SMTP control increment passes
`make test build-matrix verify-no-li`: integration/LI tests, every supported
non-CUDA binary, compile-test partitions, vet and non-LI exclusion against the LI
reference. HEAD overlays protect unrelated local event-schema drafts, whose diff
remains unchanged. CUDA execution was unavailable. DNS work was isolated from
this qualification and is not claimed implemented by this increment.


### Legacy DNS framed correlation compatibility decision

Feed eligible native DNS TCP traffic into the shared scoped query tracker before
packet-local filtering or parse-result early return in the legacy sniff/processor
owners. Packet-local parsing still supplies the original metadata projection;
this increment does not claim to account that parser's allocations.
Use the existing DNS wire validator and metadata conversion with a real native
connection generation. Length-prefixed split/coalesced messages update shared
correlation and statistics through completed-message observations; scope,
endpoints, completion capture info and generation remain explicit. No synthetic
packet is introduced. Reconstructed metadata must not be attached arbitrarily to
the fragment that completed it, and raw forwarding remains once per observation.
Only an original containing exactly one complete frame may receive that frame's
correlated packet metadata. Contributor-aware positive raw selection remains a
separate open requirement.

Tracker framing, queued pages, source contexts and descriptors share the existing
tracker byte allowance with correlation, rather than multiplying a second pool.
Active streams also obey the existing entry bound. Capture-time high-water/live
expiry, real SYN generations, conflict/gap fencing, scope separation and terminal
cleanup must hold in both legacy production paths. This adds no setting/default,
wire/storage format or event-analysis policy schema. Completion of the tracker
consolidation checkbox requires evidence from actual production integration, not
only the new native adapter's unit tests.


### Legacy DNS native TCP correlation increment

The legacy query tracker now feeds native length-delimited TCP reconstruction
into the same scoped correlator used for UDP. Native connection generations
require an observed SYN and survive source separation by exact immutable scope.
Both sniff and the edge DNS processor feed control and partial/coalesced records
before parse-result early return or positive packet-local filtering. Completed
frames update correlation/statistics independently of those filters. Exact whole
single-frame originals can receive their own matching correlation scalars;
fragments/coalesced records retain their original packet projection, and physical
forwarding/packet sinks still receive each selected original only once.

Tracker connection descriptors, native pages/context, partial frames, fetch and
decode workspace share the existing correlation byte allowance. Native active
connections also obey the existing pending-entry bound. Refusal preserves admitted
siblings, fences incomplete state and forgets the affected generation. High-water
and capture-mapped live expiry remain capture-owned. Conflict/gap, new SYN,
Reset/Stop and EOF retirement drop pending generation evidence and release native
ownership. Completed observations expose final-byte capture info from the native
scatter/gather context, even when an earlier queued physical record supplied it;
arbitrary ancillary graphs are detached rather than retained.

Reusing the complete decoder exposed three corrected projection defects:
questions after the first now advance the answer offset; name expansion shares
the bounded wire-name validator rather than stopping after ten compression hops;
and compressed RDATA uses its actual absolute offset even when later answers
follow. Exact-original scalar projection also validates question count. Invalid
or unavailable scope/network endpoints, truncated/fragmented observations,
malformed framing and generations without a SYN cannot supply correlation.

New tests split a frame at every byte boundary, coalesce frames, queue final bytes,
reuse tuples with a fresh SYN, separate scopes, exercise shared byte/entry refusal
and release, and qualify decoder answers with multiple questions, longer backward
compression chains and nonfinal compressed RDATA. Actual sniff/processor tests
prove that filtered or partial raw output does not disable correlation and that
coalesced analysis never duplicates a physical packet. The full DNS race suite
passes three repeats after the final context simplification. Packet-local parse
allocation and reconstructed contributor-aware positive raw selection remain
separate open requirements; no decryption, new settings/defaults or wire/storage
formats are introduced.


Final DNS repository qualification passes `make test build-matrix verify-no-li`,
including integration/LI tests, all supported non-CUDA binaries, compile-test
partitions, vet and non-LI exclusion against the LI reference. Independent review,
full repeated DNS race checks and real sniff/processor integration evidence above
complete the legacy DNS tracker consolidation checkbox. Its scope does not include
the separate reconstructed-message/contributor selection requirements. Checklist
totals are now 179 checked and 124 open. HEAD overlays protect unrelated local
event-schema drafts, whose diff remains unchanged. CUDA execution was unavailable.


### SMTP application parser retention compatibility decision

Account generic SMTP parser descriptors, raw-line scratch, retained metadata,
folded-header backing, recipient vectors and preview capacity in the existing
shared reassembly allowance. Reuse the native parser's checked workspace and
metadata-cost/deep-clone contracts. Replacement storage is admitted before copying
while old ownership remains held. Persistent fields must detach raw-line and
folded-string aliases before their scratch is released. Reserve protobuf/event
projection descriptors and recipient vectors through synchronous emission, with
asynchronous dispatcher custody remaining separate.

Keep all existing protocol decisions, per-command emission, recipient order,
body-size/UTF-8 preview semantics and the existing effective preview limit (which
can reach 1 MiB). Refusal fences the generation before unaccounted allocation or
publication. Transaction reset releases transaction owners; stream retirement
also releases the parser. No setting, default, fingerprint/policy schema or wire/
storage format changes. MIME/attachment and file-analysis internals remain an
explicit separate accounting requirement.

### SMTP application parser storage and projection increment

Generic reconstructed SMTP now reserves parser descriptors before construction
and scopes transient raw-line/parser workspace to each actual parse iteration.
DATA lines reserve their raw copy without a nonexistent command parser workspace;
AUTH continuations skip the unused copy. Folded headers reserve their own parser
scratch at flush. Deep-owned persistent metadata detaches small address/header
fields from full raw or folded backing before those temporary claims expire.
Recipient candidates and owned arrays have explicit capacities; full replacement
claims coexist with their predecessors. Folded strings and bounded UTF-8 preview
backing likewise preflight replacement, preserving leading empty lines, invalid
byte-run replacement, truncation and observed body-size semantics.

SMTP protobuf/event descriptors, both exact recipient vectors and immutable
preview conversion stay charged through synchronous emission and file handoff.
The event recipient copy preserves nil/empty behavior. Immutable fields transfer
to independent dispatcher custody at enqueue; this is not a claim that queued
bytes, generic event envelopes or MIME/file scratch belong to the parser ledger.
Transaction reset releases metadata, folded and preview storage; integrity and
stream retirement also release the parser, with transient iteration claims held
until their deferred cleanup. The existing generic byte allowance and all
preview/protocol settings are unchanged.

New focused tests prove refusal before parser construction/line interpretation,
detachment of tiny retained fields from large raw/header backing, recipient and
metadata replacement peaks, folded/preview old-new coexistence, UTF-8 preview
parity, no output on projection refusal, immutable queued findings across reset,
and zero terminal ownership. Existing preview tests now inspect the explicit
preview owner rather than the retired generic builder. Full email/protocol
analysis race suites and the new focused cases pass three repeats. Independent
review found no remaining issue in this declared slice. MIME/attachment and file
analysis internals, transported metadata and other producer owners remain open;
checklist totals remain 179 checked and 124 open.

Final repository qualification passes `make test build-matrix verify-no-li`:
integration/LI tests, supported non-CUDA binaries, compile-test partitions, vet and
non-LI exclusion against the LI reference. HEAD overlays protect unrelated local
event-schema drafts, whose diff remains unchanged. CUDA execution was unavailable.
No setting/default, dependency, policy schema or wire/storage format changed in
this SMTP increment. Replay work is qualified and committed separately below.


### Source-order replay timestamp pacing compatibility decision

Add optional `--replay-pace`, strictly resolved through
`hunter.offline.pace` / `tap.offline.pace` and their canonical environment variables.
Its default is false; enabling it requires file input. Thread an immutable value
to the common finite source-order runner used by both roles. The first physically
timed record seeds pacing; initial timestamp-less synthetic-zero records remain
immediate. Later gaps use nonnegative effective observation high-water progress,
including backward, synthetic and cross-file records. Explicitly timed Go-zero
is a real timestamp and must remain distinguishable from synthetic-zero input.

Start each gap after the preceding successful unbuffered handoff. Downstream or
connection waits add wall delay without catch-up bursts or advancing owned replay
clocks. Timers are cancellable and valid gaps wider than one duration are split
into checked cancellable waits rather than silently truncated. Abandoning a
pending record during wait/send reports only accepted-prefix completion time;
normal EOF and genuine reader failure retain existing valid excluded-tail timing.
There is no speed multiplier, new resource limit or performance acceptance gate.
Capture epochs, observation timestamps, input ordering and packet-loss accounting
remain unchanged. Deterministic timer tests and actual role projections must
qualify the behavior before the replay pacing checkbox is complete.


### Cancellable source-order replay pacing increment

Hunter and tap expose inherited `--replay-pace` with strict flag, canonical
environment, selected YAML and default precedence. Both defaults remain false;
enabled pacing without files fails before activation in command and direct
constructors. Loaded null/malformed boolean selections remain errors. Frozen
configuration flows through the actual hunter capture manager and tap local
source to the common finite source-order runner. All protocol subcommands inherit
the flag, with reviewed help snapshots updated accordingly.

The shared pacer waits nonnegative effective observation high-water gaps after
successful unbuffered handoff. Initial missing-time records do not establish a
physical pacing baseline; an explicitly supplied Go-zero timestamp does. Backward
and synthetic input retain existing observation-time semantics, and selected
records account for filtered intervals and file boundaries. Timer waits use
monotonic duration scheduling, split wider valid gaps into cancellable duration
chunks and stop timers on every exit. Reader work/downstream waiting adds wall
delay without catch-up bursts or invented replay/authorization clock progress.
Abandoning a pending paced or blocked-send record reports only accepted-prefix
completion time; normal EOF and genuine reader faults retain valid excluded-tail
progress. The default unpaced path keeps existing bounded no-loss backpressure.

Deterministic timer tests qualify gap order, synthetic and explicit zero,
backward/cross-file/filtered timelines, wide chunks, blocked consumers, canceled
wait/send and accepted-prefix final watermarks. Actual role-projection and
preactivation tests cover all inherited commands, strict false precedence,
loaded nulls and direct live-source refusal. Focused pacing race tests pass three
repeats; complete affected capture, hunter, local-source, shared-config and
hunt/tap command race suites pass. Independent review found no remaining issue.
Existing unpaced lane/source cancellation and no-drop backpressure regressions
also pass. This completes the replay pacing checkbox; other finite-pass lifecycle,
reader-budget and replay-format requirements remain open.

The English manual and Catalan/German catalogs document pacing, precedence and
source-clock behavior in both role chapters and the command/config references.
`make manual-check manual` passes with all 6,339 current messages translated in
each catalog; affected rendered paragraphs and reference rows were reviewed in
all editions. Catalog changes preserve unrelated entries without extraction
reflow. Final repository `make test build-matrix verify-no-li` passes integration/
LI tests, supported non-CUDA binaries, compile-test partitions, vet and non-LI
exclusion against the LI reference. HEAD overlays protect unrelated local event
schema drafts, whose diff remains unchanged; CUDA execution was unavailable.
Checklist totals are now 180 checked and 123 open.

### SMTP attachment workspace compatibility decision

Extend the existing generic reassembly allowance to synchronous SMTP attachment
processing. Reserve MIME input/parser workspace before parsing, process one
attachment at a time, and preflight bounded attachment backing and file-analysis
projection scratch before allocation. Retain these claims through synchronous
analysis and event handoff; queued events and extracted artifacts have their own
custody. Existing preview and file-size limits remain authoritative. Preserve
MIME parsing behavior without introducing an independent header limit, new
setting/default or policy, wire or storage format. Keep the compatibility helper
available for callers outside the retained runtime path. Resource refusal must
be distinguishable from malformed MIME and release every admitted temporary
owner. This increment does not establish a process RSS bound or complete the
cross-protocol producer accounting requirements.


### ECH availability and selection qualification

Existing production parsing and transport already preserve complete ClientHello
availability and ECH extension-offer counts without interpreting opaque inner
names. New regression fixtures place a recognizable SNI vector inside opaque
ECH bytes. Positive outer-name matching, negative hidden exact/wildcard matching
and absent-outer wildcard rejection exercise the native parser/content filter,
actual hunter packet filtering and event-runtime admission. Local and transported
runtime paths emit exactly one TLS event/count after a duplicate packet and
ignore forged transported inner-name/availability hints. Existing malformed,
truncated, no-extension, split-record and legacy-metadata tests qualify the
remaining availability/count boundaries.

Focused affected race tests pass three repeats. Independent review confirms the
new assertions are nonvacuous and support the ECH availability/selection checkbox.
No production, policy, wire or storage changes are needed. ECH offers include
GREASE and do not establish acceptance, decryption or knowledge of an inner name;
an observed outer cover name remains selectable. Broader TCP contributor-aware
packet selection is a separate requirement. Checklist totals are now 181 checked
and 122 open; final combined repository qualification is recorded below.


### SMTP MIME attachment and synchronous file ownership increment

Generic event SMTP now borrows its immutable preview string instead of copying
it to bytes, preflights MIME media-type and part/header workspace, and validates
using the existing attachment decode limit before invoking file callbacks. A
second pass holds one explicitly bounded attachment backing at a time. Parser
workspace covers old/new part overlap, folded headers, repeated values,
RFC2231 parameter maps, quoted-printable buffers and bounded error formatting.
The allocation-free scanner recognizes boundary whitespace without stripping
whitespace that belongs to a quoted boundary. No new header restriction is
introduced. The collecting compatibility helper remains available outside the
retained runtime path.

File analysis holds digest/hex, MIME sniffing, event descriptors, extraction-path
scratch and any exact optional content copy through synchronous event handoff.
Equivalent one-shot compatibility hashes replace unnecessary writer interfaces;
HTTP and SMTP hash outputs remain unchanged. Long-lived extraction deduplication,
artifacts and asynchronous event custody retain separate ownership. Resource
refusals increment ledger categories without masquerading as malformed MIME or
packet loss; an already valid SMTP event remains valid. Existing late malformed
MIME discards all file findings before extraction. Legacy ignored decoder-tail
errors beyond the existing retained prefix remain unchanged, so the validation
pass does not claim full-body MIME validity.

This adds no setting/default, dependency, policy identity or wire/storage format.
It does not complete other protocol parser owners or broad producer accounting;
those checklist rows remain open.


Focused attachment tests cover parser/body/projection refusal, callback-error
cleanup, overflow-safe limits, folded RFC2231 headers, quoted boundary whitespace,
legacy decoded-tail behavior, late malformed structure without extraction,
empty-content compatibility and per-part hashes/truncation. Runtime regressions
keep valid SMTP output while distinguishing quota refusal from malformed input.
Focused MIME/SMTP and ECH race checks pass three repeats; full affected
fileanalysis, eventanalysis, TLS, hunter and event-protoadapter race suites pass.

Combined repository qualification passes `make test build-matrix verify-no-li`,
including integration/LI tests, supported non-CUDA binaries, compile-test
partitions, vet and non-LI exclusion against the LI reference. The manual and
Catalan/German catalogs describe the ownership/counter boundary;
`make manual-check manual` passes with all 6,340 current messages translated in
each catalog. Affected rendered paragraphs were reviewed in all editions, with
unrelated catalog formatting preserved. HEAD overlays protect unrelated local
event-schema drafts, whose diff remains unchanged. Task-generated manual output
and cache were removed. CUDA execution was unavailable. No additional broad
checkbox is completed by this MIME increment; totals remain 181 checked and
122 open.

Independent final review found no concrete blocker in the declared MIME and
synchronous file ownership scope. Boundary whitespace, reservation cleanup,
empty-content compatibility and malformed-message publication behavior are
covered by the targeted regressions above.


### Generic TLS retained ownership compatibility decision

Extend the existing generic reassembly allowance to copied TLS handshake bytes,
raw record headers, range/header-boundary vectors and retained capture context.
Preflight explicit replacement capacity before mutation while old storage remains
charged; retain base ownership while consumed prefixes are sliced and release
fully drained or terminal owners exactly once. Dedicated HTTP/DNS profiles keep
their existing behavior.

Preflight complete TLS parser/fingerprint and synchronous protobuf/event
projection workspace from the actual handshake wire shape before deriving fields.
Include source-derived vector/text bounds, validator state and fingerprint
sorting/formatting overlap; preserve the existing complete-hello validity,
JA3/JA3S/JA4, ECH and unknown-handshake semantics. Keep claims through synchronous
publication, with asynchronous event/envelope/inventory custody separate. Refusal
fences the affected generation before unaccounted derivation or output. This adds
no setting/default, fingerprint identity or wire/storage format and does not
establish a process memory bound or complete other protocol owners.

### Finite native email completion compatibility decision

Native hunter email must finish accepted parser work before the hunter seals
finite producer custody, including accepted prefixes of failed input. Split
graceful protocol finishing from terminal cleanup: stop admission, finish native
stream input and join parser callbacks while existing forwarding/selection/store
authority remains alive. Final close then retires the retained store/generations.
Preserve explicit cancellation/deadline behavior and idempotent cleanup without
silently converting failed or incomplete interpretation into complete metadata.
Reuse the hunter's existing protocol-finisher contract and shutdown budgets;
introduce no new settings, clock advancement or replay/authorization renewal.


The existing finite-processor admission guard already rejects native email
without this finisher; preserve that guard while qualifying support. A cancelled
finish must cancel parser authority before returning its context error, while an
owned background finish retains storage until context-free admitted callbacks
actually join. Final close joins that work before reclamation. A deadline does
not authorize releasing live callback ownership or claiming successful drain.


### Generic TLS retained storage and projection increment

Generic TLS reconstruction now preflights directional handshake/header backing,
sequence ranges, header payload frontiers and merged capture context before
copying or consuming a record. Explicit replacement capacities coexist with
predecessor claims. Prefix slicing preserves the entire original allocation's
charge until replacement or drain. Record headers remain evidence until their
last contributed handshake byte is consumed; drained/terminal cleanup detaches
actual context references as well as resetting flags.

An allocation-free native handshake-shape helper bounds parsed vectors/text,
complete-hello validation and JA3/JA3S/JA4 formatting/sorting workspace before
calling the unchanged native parser. Widened protobuf vectors, ALPN descriptors
and synchronous TLS event projections are preclaimed. Parser/projection and
source-context ownership span emission, including consumption of the final
message. Existing hello validity, ECH counts, fingerprint outputs and independent
reverse-direction malformed framing behavior remain unchanged. Dedicated
profiles retain their nil generic-ledger behavior. Asynchronous output and other
protocol owners remain outside this declared slice; no broad resource row is
newly complete.

Focused tests prove buffer/context replacement refusal rollback, retained base
ownership after prefix consumption, native overlap cleanup, workspace fencing,
projection refusal before consumption/output, final emission cleanup, wire
immutability and existing fingerprint compatibility. Existing hello/ECH and
JA3/JA4 tests remain green; focused affected race checks pass three repeats.

### Native SMTP finite protocol finishing increment

Native email now implements the existing hunter finisher contract. Admission is
fenced immediately, native input closes and admitted EOF parser callbacks drain
before cancellation and background-worker join. A cancelled finisher synchronously
revokes parser authority before returning its error. Its owned background finish
keeps callback-held claims until join, and final Close preserves abort behavior
and joins before store/generation reclamation. Idempotent concurrent callers share
completion. Context-free admitted callbacks may delay final reclamation; timeout
is not permission to free live ownership.

Actual finite hunter tests advertise email selection capability, use subject-only
remote selection with default deny and exercise complete/incomplete DATA at clean
EOF and before later corruption. Complete mail reaches reliable custody with exact
original bytes, timestamps and filter IDs; incomplete DATA gains no completed
message authority. Corruption preserves its source error while accepted complete
prefixes drain, and an invalid future record cannot advance completion time.
Native callback cancellation tests retain live metadata until release/join and
verify post-finish input causes no store/output mutation. Focused native
email/hunter race checks pass three repeats. The existing unsupported-finisher
guard remains intact for other custom processors.

The broad offline finalization row remains open. A separate native event-time gap
was found during audit: local event input converts timestamps through int64 Unix
nanoseconds and zero-valued event/connection timestamps can fall back to wall time.
Explicit epoch/synthetic-zero and wide timestamp availability require a separate
clock-preservation increment; no such change is claimed by these SMTP tests.

Combined repository `make test build-matrix verify-no-li` and the main full
email/hunter/eventanalysis/TLS race run pass. One additional independent full
hunter race run intermittently failed the existing signed capture snapshot test
at its old-dispatcher rejection assertion: pending spool/runtime-close evidence
can precede dispatcher admission shutdown. This separate synchronization issue
was left unchanged and remains a verification limitation. Independent review
found no production blockers in either declared increment. Checklist totals
remain 181 checked and 122 open.


English operator text and Catalan/German catalogs document generic TLS ownership
and finite native SMTP behavior. `make manual-check manual` passes with all 6,342
current messages translated in each catalog; both new rendered paragraphs were
reviewed in all editions. The final native admission test compares store/output
state rather than the processor's always-false return value and passes three
race repetitions. Unrelated event-schema drafts were excluded through HEAD
overlays and remain unchanged. CUDA execution was unavailable. Task-owned
manual output, cache and temporary validation files are removed after this batch.


### Signed capture snapshot shutdown observation fix

The snapshot test now checks old-dispatcher rejection after observing the
replacement runtime/session under the event publication lock. Pending custody
can appear while runtime.Close emits its connection event, before dispatcher
shutdown begins; runtime closure alone is not a dispatcher shutdown barrier.
Successor publication follows dispatcher.Close and supplies the needed ordering.
The pre-acknowledgement checks still prove old custody, old matcher/proof validity,
closed runtime and the held observation boundary. No production behavior or API
changes. Independent review confirms the corrected observation point. The test
passes 50 race repetitions and the complete hunter race suite passes, resolving
the intermittent verification limitation recorded above. Checklist totals remain
181 checked and 122 open.


### Native analysis timestamp preservation compatibility decision

Keep exact native time.Time capture values separate from protobuf signed
nanoseconds. Add native envelope observation APIs that validate capture evidence,
original/view recipes, annotations and RADIUS consistently with existing native
carriers, without timestamp wire projection. Preserve authoritative effective
replay time (including synthesized Go-zero) separately from physical timestamp
availability and from source observation high-water. Explicit epoch, timed
Go-zero, backward and wide timestamps must not acquire wall time or wrap. Legacy
wire TimestampNs zero remains unavailable and retains its existing clock fallback.

Use explicit availability in flow identity, connection accounting, runtime clock
initialization and TCP completion marks rather than treating zero as absence.
Native processor event analysis must preserve enrichment/RADIUS ordering,
duplicate admission and per-observation acceptance before strict packet wire
projection; requested unsupported packet outputs keep their explicit errors.
Keep source clock ownership correct when considering local replay and remote
live ingress rather than globally changing expiry for unrelated sources.

Structured timestamp numbers retain their existing formats/precision for the
signed-nanosecond range; wider native values use seconds plus fractional
nanoseconds instead of overflowing UnixNano. Existing event/packet transport
validation remains authoritative, with unsupported wire timestamps rejected
explicitly. No new timestamp wire field, policy identity, setting/default or
output schema is introduced. Broader replay/identity/finalization checkboxes
require independent evidence and are not completed by this compatibility decision.


Native value bridging is a prerequisite, not completion of mixed-source replay
clock isolation. A tap can accept remote packet streams while local replay is
running. The shared runtime currently expires inventory, DHCP/NTP, DNS state,
TCP, connections and flow identity globally. Preserve its current expiry setting
while introducing exact native values; do not disable remote live expiry or
silently multiply full runtime budgets. Required follow-through is fixed live
and replay clock domains with actual shared aggregate admission/resource owners
across those state classes. Independent full allowances or fixed capacity
partitioning are not substitutes for the existing shared limits. Native replay
lifecycle/clock checkboxes stay open until mixed-source expiry is qualified.


### Native capture timestamp value and availability increment

Native event observation now accepts checked local envelopes directly and keeps
exact effective time separate from physical timestamp availability. Epoch,
explicit timed Go-zero, initial untimed synthetic zero and wide dates no longer
pass through an int64 timestamp carrier before analysis. Original event time is
not replaced by retention high-water. Legacy wire zero retains its existing
fallback; legacy live zero without explicit capture provenance stays unavailable.
Flow identity and connection tracking have explicit observed-time entry points,
while their legacy zero behavior remains compatible. Runtime watermarks and live
receive clocks use availability flags, including first observations before year1.
TCP marks distinguish known zero from unavailable capture time; DNS correlation
has explicit physical-time knownness and unclocked input cannot override it.

The native carrier validates capture evidence, physical lengths, original/view
equivalence, semantic encoding and RADIUS without narrowing capture time. Opaque
views keep semantic suppression. Dedicated DNS branches to its owned transport
view before touching a caller packet decoder and does not unmarshal supplied
semantic payload before DNS workspace admission. Processor native batches retain
enrichment, RADIUS normalization and annotation order, then admit analysis once
through original-index duplicate claims. Event-only native input avoids wire
projection; an unsupported requested packet output retains its explicit error
while valid local event analysis can continue.

Signed and learned capture evidence still requires timestamps representable by
its existing format. Native carriers reject wider evidence-bound times, and
capture-grant validation centrally rejects a wide date that aliases an otherwise
authorized nanosecond interval. Unsigned native analysis remains able to retain
wide dates. Structured-log numeric time formatting preserves the original
conversion within the signed-nanosecond range and avoids wraparound outside it;
TSV/JSON formats and ordinary precision do not change.

Focused native/API tests cover epoch, timed/synthetic zero, year0/year2500,
separate physical/high-water time, exact EOF, zero-time connection/identity
expiry, DNS physical-known versus unclocked correlation, and injected live clocks
starting at Go-zero. Carrier tests exercise lengths, evidence-time bounds,
metadata encoding, opaque suppression and original/view mismatch. Actual finite
LocalSource tests read independently constructed PCAPNG files into processor
batches for year2500 and initial untimed SPB, preserving native time with one
observation and no source drop. Their manual expiry setting is test-only and
supplies no evidence of mixed-clock isolation. Processor tests also qualify
wire-output refusal, original-index duplicate admission and annotation cleanup.
Core and processor/adapter focused race suites pass three repeats; independent
review found no remaining blocker within this value/knownness scope.

Global mixed live/replay expiry remains unchanged and requires the shared-owner
clock-domain follow-through recorded above. No broad replay/clock checklist is
checked by these prerequisites; totals remain 181 checked and 122 open.


Repository tests (including integration/LI), supported non-CUDA build matrix,
compile-test partitions, vet and non-LI exclusion against the LI reference pass.
Full capturegrant/conntrack/DNS/eventanalysis/flowid/logstream/native-adapter/
processor/hunter race suites pass; final processor races also qualify the explicit
annotation-only import without copying protobuf message state. The manual and
Catalan/German catalogs document exact native values, checked output bounds and
the remaining mixed-clock limitation. `make manual-check manual` passes with all
6,343 current messages translated in each catalog; the new rendered paragraph
was reviewed in every edition. Unrelated event-schema drafts remain unchanged
and were protected with HEAD overlays. No dependency, default, output schema or
wire format changed. CUDA execution was unavailable. Task-generated manual
output/cache and temporary validation files are removed after this batch.

### Shared-owner clock isolation implementation decision

The next increment adds two fixed local expiry domains, live and replay, within
one runtime and its existing bounded owners. Domain-aware identity, connection,
DNS, DHCP, NTP and inventory state shares aggregate admission and byte limits.
TCP retains one pool and page budget, with immutable domain namespaces and
predicate-scoped expiry/finalization. Wall timers advance only live state;
explicit replay progress and EOF affect only replay state. Domain selection is
local provenance, never an incoming wire assertion. Global resource pressure
remains global; timestamps from different clocks do not determine eviction
ordering across domains. Existing all-state shutdown remains available.

- [x] Integrate fixed clock domains into the native/runtime observation paths and replay lifecycle.
- [x] Verify mixed-domain expiry, finalization and aggregate resource limits before updating broader replay completion claims.


Shared-owner clock isolation now covers native local observation and default-live
remote packet analysis. Local provenance selects the domain; a transported field
cannot opt into replay. Fixed per-domain capture/expiry/readiness state preserves
known zero and year-zero observations. Reassembly callbacks retain their original
domain even when global pressure retires another stream. Replay-only EOF closes
its TCP, connection and correlation owners without resetting live state or its
receive clock. Legacy all-state EOF keeps its existing identity-cache behavior.
Aggregate counts, byte ledgers, TCP page pools and inventory scope limits remain
shared. Cross-domain pressure compares logical recency rather than capture dates;
within-domain timestamp/tie behavior remains compatible.

Finite LocalSource completion hands its final high-water to analysis only after
accepted batches drain, including a filtered tail, then finalizes Replay alone.
An actual file-reader regression deliberately finishes the reader while its
accepted packet stays queued and verifies ordering plus continued live connection
accounting. Midstream filtered-only records still have no separate ordered
processor progress marker: their high-water reaches analysis with the next
accepted record or final drain. Broad replay/clock and lifecycle rows remain open.

Independent review also corrected inventory idle expiry so elapsed live time
cannot advance capture-order eligibility, and initialized connection inventory
proof readiness explicitly for a first known year-zero observation. Tests cover
year-zero TCP handshake/service proof and DHCP/NTP/DNS exchange proof, delayed
live inventory evidence, identical tuples in both domains, paused replay during
live ticks, selective HTTP completion, DNS evidence/correlation isolation and
shared count/byte refusal. Full affected package race suites pass; focused
mixed-source, tracker and finite-drain regressions pass three race repeats.
Initial lifecycle fixture expectations for timezone representation and normalized
producer identity were corrected before the passing processor race rerun.

`make test build-matrix verify-no-li` passes with the unrelated event-schema drafts
protected by HEAD overlays. This includes integration and LI tests, supported
non-CUDA compile-test partitions and vet. CUDA execution remains unavailable.
`make manual-check manual` passes; all 6,344 current messages are translated in
Catalan and German, and the changed rendered paragraphs were reviewed in all
three editions. No dependency, configured default, output schema or wire format
changed. Two narrow increment tasks are verified: totals are 183 checked and 122
open. The broader implementation plan remains in progress.


### RADIUS and native SMTP capture-clock follow-through

RADIUS correlation and native hunter SMTP retain one shared bounded owner each.
Add explicit clock availability and fixed live/replay RADIUS domains, preserving
aggregate candidate/suppression/byte limits, direct criteria and independent
current-authorization checks. Shared RADIUS state loss must quarantine every
affected clock using that clock's own progress, including an unknown clock that
has not yet acquired a high-water. Untimed records may validate and match direct
criteria but cannot seed or inherit a timed request; competing unknown or stale
requests conservatively fence association. Native known-zero times stay exact;
wire request-first-seen remains limited by its existing nanosecond/sentinel axis.

SMTP uses supplied effective replay high-water for retention while keeping raw
original packet bytes, physical timestamps and generation evidence unchanged.
Final excluded source progress is applied after raw ingress drains and before
native finalization. The asynchronous cross-owner midstream progress marker
remains separate work: it requires parser/injection barriers rather than a
reader callback that could age an older queued message early.

- [x] Wire fixed RADIUS domains, known-time/unclocked input and selective replay finalization through actual local, hunter and processor normalization paths.
- [x] Qualify shared RADIUS capacity/quarantine, interleaved live/replay association, native timestamp validation and checked request-time wire bounds.
- [x] Use effective replay progress and explicit clock readiness in native SMTP retention, preserving original provenance and ordered finalization.


RADIUS now has two fixed expiry domains and independent ingress epochs within
one correlator. Explicit known-zero/year-zero observations remain exact; untimed
native input and absent wire timestamps validate/direct-match without timed
association authority. Unknown or backward competitors install bounded guards.
State-loss quarantine anchors separately to each affected domain, including one
whose clock is not known yet. Candidate/suppression/byte gauges remain aggregate;
per-domain cumulative counters reset with their ingress epoch and snapshots sum
them once. Logs identify the correct clock domain and epoch. A failed live epoch
allocation disables only Live; Replay survives and a later retry can recover.

Actual source and hunter paths advance RADIUS progress before demand/protocol
selection. Central normalization selects domain from native provenance, including
packet-only operation without event sinks. After accepted local batches drain,
final excluded progress precedes Replay-only correlation retirement/epoch rotation,
independently of optional event runtime existence. Current authorization checks,
transaction defaults and the existing wire profile remain unchanged.

Native provenance validation distinguishes known zero from unavailable physical
time; asserted request claims cannot replace a missing native/wire timestamp.
Request-first-seen gets its own checked transport conversion: an in-range response
cannot wrap a request timestamp from outside the signed-nanosecond range, and the
wire zero sentinel remains unavailable. Final analyzer annotation refresh retains
the exact native RADIUS sidecar rather than re-importing a narrowed carrier.
Actual packet-subscriber tests cross the signed-wire lower bound with a valid
request/response pair, preserving native analysis while refusing unsupported
projection. In-range packet output remains functional. Interleaved packet-only
and packet-plus-event paths, selective EOF, unknown competitors and known-zero
native observations pass processor race regressions three times.

SMTP now selects effective replay high-water explicitly, without initializing
pre-year-one input from a zero sentinel or sampling the live clock for replay.
Its private native expiry sidecar uses retention time while stored originals and
creation evidence preserve physical timestamps. Explicit physical-knownness keeps
known zero/year-zero SYN-ACKs from bypassing failed-generation freshness checks;
truly unavailable time retains its existing behavior. Final excluded raw progress
runs before native EOF. An actual reliable hunter/file test proves stale mail
expires from an excluded tail and incomplete DATA cannot create selected output.
Live diagnostics and aggregate mail reservations retain their existing behavior.

Full affected RADIUS/email/capture/native-adapter/processor/source/hunter/forwarding
race suites pass, alongside focused clock/freshness/boundary/output regressions
with three race repeats. `make test build-matrix verify-no-li` passes, including
integration/LI suites, supported non-CUDA binaries, compile-test partitions and
vet. CUDA execution remains unavailable. `make manual-check manual` passes with
all 6,347 current messages translated in Catalan and German; rendered RADIUS and
SMTP paragraphs were reviewed in all editions. The manual's previous hyphenated
line-wrap mismatch was corrected so its existing translation remains current.
Three narrow increment tasks are checked: totals are 186 checked and 122 open.
Broad identity, clock, accounting and asynchronous filtered-progress work remains
open; no duplicated resource allowances, new wire fields or dependencies were
introduced. Unrelated event-schema drafts remain protected and unchanged.


### Native HTTP retention and ordered SMS observation follow-through

Use effective capture progress for native HTTP retention while preserving original
physical timestamps and their availability as independent generation/correlation
evidence. Explicit known Go-zero and pre-year-one time must remain distinguishable
from missing physical time. Expiry must stop incomplete close-delimited responses;
only captured closure or genuine source EOF may complete that framing. Earlier
completed request custody must survive expiry of a later incomplete response.

SMS needs a protocol-owned replay clock, separate from a reader that can already
have reached later records. Join earlier native parser callbacks, SIP sink work
and tap injection ingestion before advancing it. Barriers must not manufacture
bytes, EOF, completion, timestamp evidence or packet statistics. Charge their
markers and channel descriptors to the existing SIP owner, including canceled
markers still queued for consumption/retirement. Preserve current authorization
checks and existing configured limits without creating per-domain allowances.

- [x] Separate physical generation freshness from native retention timestamps and qualify HTTP effective replay expiry without manufactured completion.
- [x] Provide bounded non-EOF parser, SIP-sink and finite injection drains; prevent replay SIP readers from expiring on wall time.
- [x] Wire private SMS observation progress through hunter and tap/local finite capture, including all hunter domains, lazy default controllers and final native/injection drain.

HTTP now restores physical time and explicit knownness at each control byte while
retaining native scatter/gather sequence interfaces. Its expiry fences incomplete
response framing before native flush and preserves completed producer custody.
The common native assembler accepts an optional physical-time provider for
freshness comparisons; contexts without that provider preserve legacy behavior.
Native HTTP and SMTP contexts supply independent physical facts rather than
borrowing effective high-water time. No original packet bytes are rewritten.

SIP factory drains retain each root until native closure and its parser callbacks
have both joined. A reader acknowledges an ordered marker on its next read after
releasing the previous chunk. Factory snapshots, signals, sink markers and finite
injection markers reserve metadata before allocation. Canceled enqueued markers
remain charged until the receiver consumes or retires them. Replay mode comes
from explicit native provenance; the factory constructor name alone does not
select it. Live reader deadlines retain their previous behavior.

Hunter owners serialize feed/progress, drain earlier callbacks and sink work,
then advance their private SMS clock. The domain router advances every replay
owner before feeding the selected domain. Final excluded progress is recorded,
then applied after native EOF makes accepted gap pages reachable and SIP sinks
have drained. Both transport sinks join before closing their shared controller.
Tap/local finite capture drains native engines, sinks and injection ingestion
before per-record SMS progress, and applies final progress after the native
finisher and injection consumer join. Default lazy controllers bind the same
private clock, including when no explicit SMS filter was configured. Native UDP
processor observation preserves replay provenance before observers run.

Regressions cover known-zero/year-zero and missing physical time, backward
physical observations, paused replay, exact expiry, callbacks blocked in flight,
marker refusal/cancellation/retirement, lazy SMS initialization and ownership
release. Actual hunter HTTP file output preserves completed originals while an
excluded future tail cannot complete an incomplete response. Actual tap PCAPNG
cases release valid multipart keyword output with physical Go-zero or untimed
records, including a second message held behind a native sequence gap until EOF.
Source tests independently observe final private-clock expiry after the finisher
and injection queue join; terminal zero controller statistics alone are not used
as expiry evidence.

The broad replay/clock and lifecycle tasks remain open. SIP registries, call
selection and media buffers still need their own clock integration. Inherited
call-selection revalidation is not qualified by direct SMS selection tests.
Midstream BPF-excluded progress across all protocol owners also remains open;
these changes qualify accepted-record ordering and final excluded source tails.
Current authorization, kernel lease, pacing, reconnect and shutdown clocks are
unchanged. No dependency, wire schema or configured product limit changed.

Qualification: `make test`, `make build-matrix` and `make verify-no-li` pass with
the unrelated event-schema drafts protected by HEAD overlays. Supported non-CUDA
binaries, compile-test partitions, vet, integration and LI suites pass; CUDA
execution remains unavailable. Full affected HTTP/email/hunter/source/VoIP/
pipeline/native-reassembly/SIP-flow/SMS-flow races pass. Focused clock, barrier,
actual finite tap and hunter regressions also pass three race repetitions. The
new timer regression uses the common factory so it compiles in every role.
`make manual-check manual` passes with all 6,349 current messages translated in
Catalan and German; both changed paragraphs were reviewed in rendered English,
Catalan and German editions. Generated outputs were cleaned. Three narrow tasks
are verified above: totals are 189 checked and 122 open. The broader plan remains
in progress; unrelated event-schema drafts are unchanged and excluded.


### SIP call, selection and media retention clock follow-through

Bind call trackers, hunter matched-call/raw buffers and tap local call processors
to immutable observation clocks at construction. Keep physical call presentation
and packet timestamps separate from retention activity. Replay analysis must not
expire from wall janitors or completion timers; captured progress drives exact
idle and trailing-media deadlines. Lookup, refresh, pin and media-resolution
paths must not revive expired authority between maintenance ticks. Preserve the
existing independent authorization and learned-capture lease clocks.

Hunter domains need independent mutable clock objects because their parser drains
are sequenced individually. They receive the same ordered pass progress, while
one domain cannot age another domain's callbacks before its own drain. Each
hunter domain shares its clock across call tracking, buffering and SMS. Tap
children share the source's ordered private protocol clock: all native parsers,
sinks and injection ingestion have drained before it advances. Final VoIP source
call-selection cache progress also waits for native EOF and injection drain.

- [x] Integrate capture-owned observation clocks into hunter call tracking, matched-call buffers and pending SIP analyses, preserving physical times and current selection proofs.
- [x] Integrate tap call/endpoint retention and exact-lifetime completion grace with ordered source progress; prevent stale live ingress from reviving expired call/media authority.
- [x] Qualify native finite replay and final call-selection ordering, and make parser joins release terminal registry retention before signaling completion.

CallTracker retains separate known activity and completion deadlines, with
explicit physical-time variants for native SIP updates. Replay starts neither
its wall janitor nor completion timers. Idle expiry respects existing pins;
completion grace remains exact-generation authority. An expired tracker-owned
call cannot acquire a pin or refresh its endpoints. External shared-registry
calls retain their owner's lifecycle semantics rather than being rejected merely
because they have no private tracker entry. Reentrant lifecycle callbacks refuse
expired authority without recursively acquiring the lifecycle gate.

BufferManager uses its bound clock for temporary buffers and matched selection.
Inclusive expiry precedes public and retained-helper lookup/refresh paths;
current policy and registry-lifetime checks remain independent requirements.
Pending UDP parse decisions use the same retention timeline and are retired
without an unbounded temporary identifier vector. Packet bytes and original
physical timestamps remain unchanged. Runtime clock pointers are excluded from
configuration serialization; configured byte/count/age limits are unchanged.

The tap processor separates physical SIP/RTP updates from retained call activity.
Replay completion entries are exact-lifetime capture-time deadlines, with timeout
grace based on the original idle deadline. A large progress jump past both idle
and grace cannot open a fresh grace window. Live semantic ingress expires stale
calls before selection, endpoint resolution or refresh, independently of periodic
janitor scheduling; observational call/stat snapshots do not age state.

Actual tap PCAPNG replay verifies that a multipart SMS recovered beyond a native
TCP gap reaches output before final excluded progress retires its call state.
The call retains its physical Go-zero creation time. Source tests verify that
accepted call-selection evidence remains available to native EOF callbacks and
is aged only after finalization. Existing non-VoIP finalization order is preserved.
Parser worker completion now follows release of the drain registry's final fixed
allocation reference and closure of the worker signal; a returned join therefore
permits immediate budget reuse without racing terminal ownership cleanup.

The broad coherent-clock, identity and replay parent tasks remain open. This
increment does not qualify midstream BPF-excluded progress across every owner,
all legacy local/sniff composition paths, or every media/association cache.
No new wire schema, dependency, authorization window or resource allowance is
introduced. Unrelated event-schema drafts remain excluded and unchanged.

Qualification: `make test build-matrix verify-no-li` passes using HEAD overlays
for unrelated event-schema drafts. This covers integration and LI tests,
supported non-CUDA binaries, compile-test partitions and vet; CUDA execution
remains unavailable. Full affected hunter/tap/VoIP/source/pipeline/reassembly/
SIP-flow/SMS-flow/call-registry races pass with `all,li` tags. Focused tracker,
matched-buffer, processor, actual finite tap and source-finalization regressions
pass three race repetitions; the immediate-retry parser join regression also
passes 100 race repetitions. Nonpositive tracker idle expiry retains its prior
disabled semantics while independent completion grace remains enforced.
`make manual-check manual` passes with all 6,350 current messages translated in
Catalan and German; changed rendered VoIP paragraphs were reviewed in all three
editions and generated artifacts cleaned. Three narrow increment tasks are
verified: totals are 192 checked and 122 open. Queued inherited selection still
needs qualification through final downstream publication; callback/cache tests
alone do not establish that broader selection-evidence requirement.


### Queued local selection and configuration preflight follow-through

Local tap batches already revalidate retained SMS and processor-authorized
association checks before source publication. Keep those same original checks
with queued local batches and repeat them at central consumer admission, before
learned admission, analysis, PCAP, LI or subscriber/upstream output. Rule
replacement/removal must reject obsolete original selection; surviving original
alternatives must be trimmed accurately. Cache retirement alone must not revoke
immutable evidence for an already-selected packet or authorize a later packet.

- [x] Retain local source release checks across batch queueing and apply them before processor side effects, preserving exact payload and lifecycle cleanup.

The local-only batch hook runs once under exclusive consumer ownership. It is
not imported from or exported to the wire. Source publication keeps its original
check as well; rejected envelopes release forwarding ownership immediately,
while lifecycle completion remains separate and idempotent after the processing
attempt. Retiring an abandoned batch clears the hook without running authority
checks or acknowledging parser completion. Revalidation compacts the live packet
slice while original forwarding ownership remains independently releasable.

Actual finite SMS capture feeds a real local source, pauses after its batch is
published, changes the application policy, then runs the central processor.
Same-ID replacements that still match the captured bytes are rejected because
their predicate lifetime changed. Unchanged original predicates survive, and a
partial replacement retains only the unchanged original filter ID at subscriber
output. All-dropped batches complete lifecycle cleanup once and reach neither
packet-receipt accounting nor later pipeline stages. Source tests separately
cover remote withdrawal/reuse/revision, inherited frozen-proof survival after
cache expiry, refusal of later inheritance, wire omission and abandoned cleanup.
This verifies existing local checks; it does not claim new checks for every
protocol path or final transport admission after later downstream queueing.

The configuration verification row in Phase 1 is qualified by actual Cobra
preflight and direct protocol command entry tests. Valid environment values
replace malformed YAML leaves, and valid CLI values replace malformed environment
and YAML values across all nine shared count settings. Invalid independent owned
leaves still reject; unrelated processor objects remain isolated. Negative
capacities, platform/allocation/aggregate/product/duration/byte overflow and
unsupported explicit budgets/protocol capabilities fail before runtime entry,
detector initialization, persistent-store construction or debug listener setup.
Valid resolved values are checked at the first post-preflight runtime boundary.
No production validation change or dependency update was needed.

The hunter unsealed inherited-batch cache-expiry distinction remains unfinished;
it is not covered by this local consumer admission increment. Broad queue/restart
selection and source-policy publication rows remain open.

Qualification of this committed increment: `make test build-matrix verify-no-li`
passes with unrelated event-schema drafts and unfinished hunter association
changes protected by HEAD overlays. Supported non-CUDA binaries, role compile-test
partitions, vet, integration and LI suites pass; CUDA execution remains unavailable.
Full affected processor/source/filtering/upstream, hunt/tap and pipeline races
pass with `all,li` tags. Real local publication, source ownership and Cobra
preflight regressions also pass three race repetitions. `make manual-check
manual` passes with all 6,351 current messages translated in Catalan and German;
the added local-admission paragraph was reviewed in all rendered editions and
generated artifacts cleaned. The original configuration verification row and
one narrow local-queue task are checked: totals are 194 checked and 121 open.
No qualification or completion is claimed for the separate hunter association
changes, which are excluded from this increment.


### Native replay domains and terminal input errors

The shared PCAPNG reader now accepts multiple sections and interfaces, including
mixed section byte orders and per-interface link types, resolutions and offsets.
Each original record retains its section/interface identity, physical offset,
ordinal and original timestamp through direct, finite and indexed/gzip readers.
BPF runs against the original link type. IPv4 namespaces and IPv6 scopes prevent
identical fragment tuples from joining across interfaces or sections while
sharing the existing family resource limits. Section changes retire prior state.

One input operation shares a bounded pool of 4,096 active interface descriptors
across concurrent cursors. Failed construction releases only its own admissions;
section transitions, EOF and close release descriptors without double release.
This does not complete configurable packet/record/reader-memory budgets or the
broader resource accounting row. First-record PCAPNG priming retains the record
for delivery exactly once; it does not publish it during preflight.

Checked framing rejects invalid finite section boundaries, premature EOF,
misaligned blocks, missing packet padding, unknown interfaces and invalid
interface-statistics timestamps/options before accepting an affected record.
Statistics use their own interface clock without replacing packet facts. Tests
preserve earlier valid records on streaming failure and verify indexed storage
recovery without a partial base. Existing fractional timestamp and gzip error
coverage remains in force.

Actual reliable hunter tests replace or truncate an input after its first
accepted original record, then verify accepted-prefix custody, original times,
typed source-change failure and joined completion. Actual finite tap event tests
cover complete/incomplete SMTP at EOF, corruption, changed input and cancellation;
incomplete messages do not become completed files or messages, and terminal
connection observations use captured high-water time. These tests do not close
the broader output-profile row: finite hunter event-only transport remains
unsupported, and full wire/restart file identity and all reader budgets remain
open.

The Phase 11 framing validation and native input/time matrix rows are checked
against direct, finite, indexed and gzip tests, including both byte orders,
multiple sections/interfaces, original link types, duplicate arguments, backward
and synthetic timestamps, and fresh-pass reset.


### Hunter inherited association admission

- [x] Separate hunter preadmission call association from continuing immutable rule authorization and qualify unsealed batch cache expiry.

The hunter and VoIP adapter now carry separate association and continuing
authorization callbacks. Both producer entry points validate the association at
admission. Only nonempty immutable original owner token sets permit analysis
association retirement afterward; absent or empty owners retain the conservative
continuing check. Generic batch admission follows the same rule as observed
packet admission. Existing policy, remote grant and signed-evidence checks remain
active at their publication boundaries, and legacy adapters retain both checks.

Regressions cover association expiry before admission, cache expiry after
admission, missing owner evidence, continuing callback withdrawal, policy expiry
and signed-proof invalidation. A real Hunter-to-VoIP inherited TCP BYE survives
25 hours of replay analysis-cache retirement after admission, while removal and
recreation of its original SIP rule still rejects it. This closes the narrow
hunter distinction left unfinished in the previous local consumer increment;
broader queue/restart and source-policy publication rows remain open.


Mixed-link reader metadata is normalized before entering bounded native
retention: the library's internal link-type ancillary carrier is redundant with
the checked physical context and does not escape into the closed ancillary
accounting contract. Actual tap native multipart SMS and call-clock regressions
retain their expected originals and pass three race repetitions.

Qualification of this increment: `make test build-matrix verify-no-li` passes
with only the unrelated event-schema drafts isolated by HEAD overlays. Supported
non-CUDA role and LI builds, compile-test partitions, vet, integration and LI
suites pass; CUDA execution remains unavailable. Full affected hunter,
forwarding, VoIP and pipeline races pass with both `all` and `all,li` tags.
Capture, offline, processor/source and processor races pass with `all,li`, as do
final hunter/tap command and capture races after normalizing mixed-link metadata.
Focused association, native tap, multidomain, section/statistics, fragment and
terminal input regressions pass three race repetitions. `make manual-check
manual` passes with all 6,353 current messages translated in Catalan and German;
affected paragraphs were reviewed in all rendered editions and generated
artifacts cleaned. Totals are 197 checked and 119 open. No dependency or wire
schema change is included.


### Finite event completion and replay option validation

Explicit hunter file-event mode now uses the selected reliable or memory-only
profile without enabling packet custody or falling back to packets. Packet mode
retains its existing reliable-packet requirement. Configuration builders and real
Cobra preflight cover every protocol command, preserving ordered duplicate file
arguments and the selected delivery profile before stores or capture exist.

The finite source waits for its sole event consumer to finish accepted input,
join configured native protocol finalizers, run replay TCP EOF before advancing
the final excluded-record clock, close the runtime, and join dispatcher/sink
admission. Cancellation uses an uncanceled cleanup context for that join;
returning from a canceled dispatcher wait is not permission to close the spool
while its workers still own it. Initial finite mode readiness is consumed once;
the event consumer uses the already-validated result instead of waiting for a
second one-shot registration notification. Replay starts no live expiry worker.

A read-only atomic spool completion snapshot binds the source/session and final
event/batch tail to retirement and storage state. Offers are not receipts.
Completion requires receiver retirement through the sealed target, no pending
records/losses, and no uncertainty/checkpoint/cleanup fault. Identity or production
changes after sealing fail explicitly. Existing reliable receiver ACKs represent
durable custody; memory-only ACKs represent volatile receiver acceptance. Final
management publication still waits for its own acknowledgement. No event storage
format, signature input or producer identity format changes.

Actual hunter/processor tests cover both profiles, empty input, corruption,
changed input, held ACK cancellation, final status acknowledgement, recovered
pending events in the original session, backward/original physical time and
HTTP EOF before an excluded future tail. Complete and incomplete SMTP DATA runs
through the real event receiver at EOF and on later corruption. Incomplete DATA
cannot become completed mail/files; terminal observations retain captured time.
Together with existing real reliable-packet hunter and local tap tests, this
qualifies the original changed-input/termination/finalization row. Full repeated
passes, every protocol selection boundary and complete wire file provenance keep
their own open tasks.

- [x] Reject unsupported hunter/tap replay option requests in owned configuration and environment namespaces before runtime entry.

Only the existing files and pacing options are accepted. Explicit unsupported
repetition/ordering options fail even with false, zero, null or empty values;
unknown command flags also fail. Known source/pacing precedence and other role
namespaces remain intact. This enforces the current supported contract while
finite repeat-count support remains unfinished; the broader offline reuse and
repeated-pass tasks stay open.

### Capture queue retirement observations

- [x] Count abandoned queue-owned capture products at their owners and publish optional cumulative hunter/tap observations through processor diagnostics.

The new `capture_queue_retired_packet_products` counter measures owned
`PacketInfo` products abandoned before selection, rather than unique physical
originals or selected forwarding envelopes. It covers input lanes, merger
in-flight work, discarded output and retired consumer work. Markers, successful
SIP demotion and cancellation before ownership transfer do not increment it.
Source-owned snapshots accumulate across capture buffer replacement, preserve
detached values and saturate with the existing counter marker.

The optional field uses data statistics tag 19 and management statistics tag 51.
Batch/heartbeat adapters, processor registry/status/topology, CLI JSON and remote
TUI preserve absent legacy values versus measured zero. Local tap reports the
same stage; a GRPC source without its own capture queue does not fabricate a
native measurement. Existing selected-envelope retirement and legacy aggregate
values remain compatible: the new field is not summed into legacy drops, and
previously counted dequeued drops remain counted once. Remaining generic-drop
aliases still need their separate classification work.


Native replay tests distinguish an explicit Go-zero observation from an initially
untimed record, retain the known effective high-water clock and count each input
once. The existing event encoder rejects Go-zero timestamps: these observations
produce exact unsupported-event omissions and acknowledged loss-only coverage,
not substituted future payload timestamps. This limitation remains visible in
operator documentation and does not qualify complete wire time/provenance
support. Representable Unix-epoch-zero and backward event times preserve their
original payload timestamps.

Independent review extended capture retirement coverage to startup prepolicy
queue discard and local detection-worker/dispatcher tails on cancellation.
Deterministic regressions cover those owners, including marker exclusion,
payload release, unchanged legacy aggregates and idempotent cleanup/replacement.
Legacy descriptor tests now remove the corresponding synthetic oneofs together
with omitted fields, validate retained indexes and verify that nil/zero/nonzero/
saturated tag-19 values survive old-peer replay as exact unknown bytes. Original
batch digests and signed custody receipts remain valid; signing inputs are
unchanged.


Qualification: the new real finite event/completion suite and native zero-time
omission tests pass three race repetitions, as do actual SMTP event EOF/error
runs and command profile/Cobra preflight tests. Full affected capture/source,
telemetry adapter/processor/remote/TUI and event transport race suites pass.
Packet receipt compatibility tests also pass three race repetitions, preserving
original signed custody across a pre-tag-19 descriptor round trip. Independent
review findings on canceled dispatcher join and abandoned prepolicy/local worker
queues were fixed and covered by ownership barriers.

`make manual-check manual` passes with all 6,361 current messages translated in
Catalan and German. The event lifecycle, telemetry and zero-time limitation text
was reviewed in rendered editions; generated output and review browser resources
were cleaned. The existing gettext/mdBook build-version warning remains visible;
all editions and contract checks succeed without changing tool versions.

Final required qualification: `make test build-matrix verify-no-li` passes with
only unrelated event-schema drafts isolated by HEAD overlays. Supported non-CUDA
role/LI builds, compile-test partitions, vet, end-to-end integration and LI suites
pass. CUDA execution remains unavailable. Full hunter/event spool/event forwarding
and hunt/tap command races pass with `all,li`; the complete telemetry owner and
consumer race suites also pass. An ordinary restart test initially encountered a
loopback port collision while full ordinary and race suites overlapped; running
the final required checks sequentially passed without changing that test or its
behavior. The original termination row and two independently verified scoped
tasks are checked: totals are 200 checked and 118 open. Finite repeat counts,
full reader budgets, complete wire time/provenance and broad stage-loss/shutdown
classification retain their open requirements.


### Repeated-pass custody upgrade boundary

Command-level finite repeat counts remain unsupported until the complete hunter
and tap pass lifecycle is exposed. Repetition must keep the authenticated registration, verified policy
lease and original remote-rule expiry anchors; it cannot recreate those owners
or refresh authority merely to restart an input file.

Reliable packet passes require distinct durable capture identity. The planned
explicit empty-spool epoch transition retains the immutable v1 identity file as
an origin anchor and publishes a v2 checkpoint containing the current identity
and rotation generation. Existing v1 directories remain readable and unchanged
until explicit rotation. Stored packet/loss record encodings and signed receipt
inputs remain unchanged. A rotation requires joined producer/payload owners,
settled custody and losses, no orphan cleanup or uncertain storage, and no pinned
configuration epoch conflict. It creates a fresh cryptographic producer session
as well as a fresh capture epoch: existing ACK APIs do not carry the epoch, so
retaining the session while restarting sequence numbers could alias old receipts.

Only one checkpoint replacement publishes the transition. Before-publication
failures retain the old identity; uncertain publication freezes mutation until
reopen; a committed checkpoint establishes the new identity even if later cleanup
reports an error. Reopen validates its invariant source/destination/scope/storage
settings against the immutable origin anchor. A pristine same-target retry is
idempotent. Old binaries must refuse a v2 directory rather than reinterpret or
reset it; downgrade and unverified reverse migration are unsupported. This is an
explicit storage compatibility change, not an authorization renewal. Packet
payload stream replacement uses the existing authenticated registration and
must join the old stream before transition and accept the replacement before
new capture begins.

Implemented internal boundaries now cover a successful source completion token,
an explicitly joined consumer and empty old queues before source rearming. The
old epoch remains valid through its tail; only successful preparation retires
it. Capture policy stays pinned across the gap, original completion snapshots
remain usable, changed inputs are preflighted again and new activation mints a
fresh epoch. Concurrent telemetry reads use synchronized buffer publication.
Terminal buffer closure also detaches its context after an already graceful
drain, without inventing discarded output.

Owned replay detectors can clear cache, flow and learned SIP promotion state and
rewind their observation clock after that join. They retain the configured
matcher, policy lifetimes, accelerator resources, limits and cumulative counters;
live or borrowed observation timelines cannot be reset this way. Reliable raw
stores implement the v2 transition above, and delivery counters reset only their
per-identity attempt frontier. Payload replacement joins old sender/control work,
accepts a replacement ingress probe on the same registration and checks original
authority before rotation and admission. Its setup deadline is separate from
the accepted stream lifetime.

These are prerequisites, not command-level repetition. Remaining work includes
the single-run pass loop, fresh native protocol owners, event EOF/flush/reset
without closing run-owned producer/session/dispatcher/transport, equivalent tap
integration, positive finite-count configuration and actual multi-pass
end-to-end qualification. Repeat requests continue to fail explicitly. The two
scoped internal tasks are checked; the broad replay requirements stay open.

Qualification: source-boundary and complete packet-spool race suites pass three
repetitions. Full affected buffer/detector, connection, forwarding and packet
delivery race suites pass. Tests cover changed inputs, historical completion
tokens, joined/drained refusal, old receipt/callback fencing, storage publication
faults, original authority expiry and replacement setup deadlines. The existing
changed-input event regression now waits for its second valid FIFO-owned
original before changing the file; it retains strict event ordering/timestamps
and passes 20 ordinary and 20 race repetitions across both delivery profiles.

`make test`, `make build-matrix` and `make verify-no-li` pass with the two unrelated
event-schema drafts isolated by HEAD overlays. Required non-CUDA build partitions
and vet pass; CUDA execution remains unavailable. No manual content changes or
dependency changes are needed for these internal APIs. Totals are 202 checked
and 118 open.

The final complete hunter and hunt/tap command `all,li` race suites also pass,
run after the ordinary integration suite so restart fixtures do not overlap.

### Single-run hunter pass integration

The hunter now accepts an internal optional positive finite pass count. The
constructor copies the supplied count, rejects zero or live-source combinations
and retains one pass when omitted. One `Hunter.Start` owns the loop; each pass
joins source/native work and settles its negotiated packet/event delivery before
any new source opens. Source failure delivers its accepted prefix and terminates
the run. Pass-transition failure records a terminal diagnostic cause; final
normal completion and its acknowledged heartbeat happen only after the last pass.

Reliable raw repetition replaces only joined payload transport, rotates the
settled spool session/epoch, resets its attempt frontier and publishes a fresh
unstarted packet producer before accepting the replacement ingress probe. Actual
capture starts afterward. Producer publication is synchronized with the single
run-owned LI watcher; an already joined pass is not treated as an authorization
failure merely because its producer is closed. Event repetition keeps its
producer/session, sequences, dispatcher, sink, spool and transport. Each consumer
owns a separate completion holder; native EOF and final observation precede
runtime reset and dispatcher flush, and a frozen custody target must retire
before rearming. Old finalizers cannot seal a successor holder.

Pass reset joins DNS callbacks before rewinding their shared detector clock,
recreates DNS and configured HTTP children and resets only the replay RADIUS
domain. Native command factories recreate email and plain/scoped VoIP owners,
including their reassembly, clocks, call/buffer and SMS analysis. Matcher policy,
selection lifetimes, configured retention owners, remote media/learned authority,
original registration and cumulative telemetry remain run-owned. A successful
native setup detaches its operation deadline from the installed worker lifetime;
failed setup cancels and joins the unpublished owner. Every native close joins
callbacks even when resource cleanup reports an error.

Current authority is checked immediately before each finite source activation.
A signed online-only lease regression disconnects the original lease after a
joined first pass and proves that the prepared second pass cannot read records,
create a source generation or publish an epoch; no replacement lease is installed.
This proves unavailable authority refusal, without pretending to test elapsed
expiry using a fabricated future wall time. Pre-activation failure after native
setup joins that new owner before event dispatcher/spool teardown, including
cleanup-error reporting and reentrant close callbacks.

Real mTLS hunter/processor tests replay three passes with exactly one registration.
Raw tests verify three distinct custody sessions/epochs, identical original
bytes, restarted per-session batch sequences and cumulative acknowledgement and
attempt counters. Reliable and memory-only event tests keep one producer session,
advance event sequences, preserve original times and create fresh connection UIDs
for reused tuples. Actual native selection/custody uses and joins one owner per
pass. Held receiver receipts prevent another pass; cancellation does not rotate
identity or read more input. Corruption terminates after its settled accepted
prefix. New pass tests and affected native, event, reset and authority checks pass
repeated race runs; the complete hunter and hunt/tap command race suites pass.

Public repeat configuration and equivalent tap repetition remain open. Existing
command/config requests for repeat options still fail explicitly; this increment
does not claim tap parity, every-protocol repeated end-to-end qualification or
complete wire time/provenance support. The scoped internal task is checked;
totals are 203 checked and 118 open.

Final required qualification passes `make test build-matrix verify-no-li` with
only the unrelated event-schema drafts isolated through HEAD overlays. All
supported non-CUDA roles and LI partitions compile and vet; CUDA execution
remains unavailable. No dependencies or manual text change in this increment.


### Public finite counts and local tap pass settlement

`--replay-count` now selects a positive total number of passes over the entire
ordered file list for hunter and non-LI tap. The setting is
`hunter.offline.repeat_count` or `tap.offline.repeat_count`, with documented
environment equivalents and flag/environment/YAML/default precedence. Omission
retains one pass; explicit counts require files, zero/unlimited and malformed
counts fail before runtime effects, and the internal unsigned 32-bit count bound
is enforced. Protocol command tests cover shared projection and precedence.

Tap retains one LocalSource, processor, batch stream, policy and output sinks.
Ordered local pass markers join native EOF, accepted processing, selective replay
analysis retirement and output flush before revalidation and rearming. Recreated
native owners use the existing run lifetime; DNS, application analysis and SMS
state reset at the joined boundary. Native lifecycle observers are rebound before
new capture admission. Cumulative counters and original authorization anchors
remain intact. Live sibling state is retained instead of resetting the shared
runtime wholesale.

Repeated tap call lifetimes use private scoped analysis keys, including a separate
live namespace in that composition. Original Call-ID values remain in packet
subscribers, correlated call legs, filenames and command metadata. Per-call files
remain distinct through exclusive creation. SMS domains share the existing
assembly limits while separating capture clocks and fragments. Ordinary one-pass
capture retains its original call identity behavior.

Repeated capture with LI remains explicitly unavailable before source/service
activation: logical LI correlation and media state still need isolation without
renewing original authority. Offline tap upstream packet forwarding remains
unsupported because that transport does not carry the required replay provenance.
The broad reader-budget, wire identity/time and complete output-profile rows stay
open; this increment does not claim every-protocol repeated end-to-end coverage.
The bounded-reader/source-order/default-pass row is now verified and checked;
totals are 204 checked and 117 open.


Pass settlement also checks matching in-flight call finalizers after writers have
left their active map. Callback reentry receives an explicit unsettled error
instead of waiting on itself; another scope can still settle. Required finalizer
and file-close failures remain sticky, so disappearing writer entries cannot
turn a failed closure into successful next-pass admission. Barrier regressions
cover blocked callbacks, sibling progress and earlier close failures.

Startup failure now joins installed native owners before processor outputs close,
even if source capture never started. Source stop is terminal. Native abort joins
constructor-owned registry janitors, grace callbacks and admission retry workers
as well as parser/injection owners; normal EOF still drains accepted native output
before retiring these owners. Actual startup-failure and adapter/bridge callback
barriers pass repeated race tests.

English documentation and Catalan/German catalogs describe finite counts and the
remaining LI/upstream limitations. `make manual-check manual` passes with all
6,372 current messages translated in both catalogs. Rendered desktop/mobile
review covers hunt/tap and both reference tables in every edition; generated book
and browser resources are cleaned after review.


Qualification passes `make test build-matrix verify-no-li`, the complete hunter
and command race suites, the final source/command race suites, and repeated
focused processor/output/SMS/native lifecycle races. The command help snapshots
were reviewed with only the new inherited count flag changing their output.
The unrelated event-schema drafts remain unchanged and excluded from this work;
HEAD schema/generated-code overlays isolate those drafts during qualification.
All supported non-CUDA build partitions compile and vet; CUDA execution remains
unavailable. No dependency versions or performance acceptance gates change.


### Central analysis clocks for repeated local capture

Repeated local tap now advances separate call-aggregation and correlation
high-water clocks as each consumer reaches each original envelope. The two
stages do not borrow later records' time from another stage or the end of the
batch. Unrelated valid records and no-output processing paths still advance
expiry; final excluded-source progress reaches both owners before settled EOF
finalization. Physical packet and display timestamps remain unchanged.

Retry, BYE/timewait, grace, SMS assembly and active correlation decisions use the
private replay clock. Pauses and connection waits cannot age them through wall
time. Concurrent live calls retain their normal clock. After a pass settles,
lookup indexes and active clock ownership retire; displayed correlation history
keeps the existing run-clock retention interval. Configured output-idle limits,
tombstone retention, credentials and authorization remain run-owned.

Deterministic tests cover inclusive deadlines, backward progress, known zero and
pre-year-1 internal clock values, unrelated-record SMS expiry, frozen replay with
advancing live time, phone windows, retired history and actual multi-record batch
processing, including the earliest no-output shortcut. Full affected VoIP and
processor race suites pass in ordinary and LI builds; focused new cases pass
three repetitions. This qualification covers repeated local tap. Single-pass
mixed-live isolation, central raw-hunter pass ownership and complete wide/untimed
wire provenance remain open, so the broad clock/replay rows remain unchecked.
Task totals remain 204 checked and 117 open.


### Configured native reader budgets and accepted-prefix output

Hunter and tap expose the six offline reader limits through strict unsigned
CLI/environment/YAML resolution. Defaults are 1 MiB captured packet, 16 MiB
decoded record, 64 MiB aggregate reader buffering, 1 GiB task-owned temporary
storage, 1,024 sequential arguments and 4,096 active interface descriptors.
Explicit settings require files, including default-valued overrides. Native
configuration owners apply and clone these defaults before resource construction;
invalid values, arithmetic, relationships and workspace sizes fail early.

The existing 64-source concurrent merge bound remains separate from sequential
argument count. One operation shares buffering and interface reservations across
preflight/execution/readers. Readers pre-reserve conservative overlapping block,
packet, gzip/bufio/option and descriptor workspace. PCAPNG retained section,
interface and replaceable statistics metadata is charged before library
allocation and released at its actual consumption boundary. Exact optional
interface-table capacity avoids unaccounted append growth; the vendored reader
uses its existing Go language baseline. No dependency version changes.

Indexed/backing consumers reuse the existing Storage memory ledger; a broader
storage disk allowance is rejected instead of inventing another temporary
allowance. Native source-order gzip streaming creates no temporary files.
Limit faults preserve accepted prefix delivery, and failed cleanup retains its
reservation until retry succeeds. Tests cover aggregate sibling pressure,
metadata-heavy admission, section/statistics replacement, format/GZIP limits,
cancellation/cleanup, immutable owner configuration, and real 65/1,024-argument
source-order decoding from command-projected settings.

Independent clock review also found a per-call output ordering issue: later
records could expire a call while earlier accepted records still awaited the
batch's writer stage. Replay-scoped non-LI per-call output now admits and writes
each accepted record before the next observation advances expiry. Later output
skips those attempts. A regression verifies exact original SIP bytes/timestamps,
one close callback and rejection of later expired media; disabling early writes
reproduces the failure. Ordinary/live/LI ordering is unchanged by this fix.

Full capture/offline and vendored pcapgo race suites pass, along with repeated
focused resource, owner, command and clock/output regressions. Every protocol's
CLI/environment/YAML projection, strict preflight and reviewed help contracts are
covered. `make test build-matrix verify-no-li` passes; focused regressions cover
the subsequent output-order correction. English/Catalan/German manual checks and
build pass with all 6,425 current messages translated per catalog; rendered
checks cover twelve pages at desktop/mobile sizes. Generated book/browser state
is cleaned. Reader-budget work is checked; totals are 205 checked and 116 open.
The broader replay identity/clock/output-profile and cleanup rows remain open.

### Finite LI tap replay and accepted call output

Repeated local tap capture now carries an immutable pass ordinal and first
capture epoch through source activation, native EOF and downstream settlement.
Failed activation cannot publish the next ordinal. Private capture scope and
call keys accompany local processing only; original packet timestamps, SIP
Call-ID, protocol payloads and wire fields remain unchanged.

Each pass owns separate SIP/RTP media attribution, pinned call membership and
physical delivery identities. Compact delivery keys retain the existing
128-byte custody bound; logical call correlation continues to use the original
Call-ID and the existing v1 store contract. The first pass uses ordinary
correlation. Later passes only look up a still-retained logical decision: they
cannot add response/request evidence, allocate records, refresh activity or
extend deadlines. Missing or expired decisions use the deterministic standalone
Call-ID hash. Physical EOF does not terminate the retained logical decision.

Finite replay snapshots retain their original scoped call admission until
callback completion or cancellation. This lets a later request resolve an
earlier response without a per-record wait, while physical finalization joins
accepted callbacks before closing output. Cancellation, rejected handoff and
normal completion release that admission exactly once. Required finalizers drain
accepted replay X3 reorder entries before retiring physical calls; current task
and destination authorization and original delivery deadlines still apply.
Concurrent live calls retain their lifecycle gates and cannot forge replay
ownership through a raw Call-ID. Residual admitted calls without an analyzer or
writer observation also retire at the pass boundary.

RADIUS retains its run-owned allocator and original exchange expiry. A fresh
physical epoch identifies a new replayed exchange; request and response share a
CIN within that exchange. Rearming does not renew the original request deadline,
replace the allocator or change task generations. Revoking a task between passes
suppresses later LI output while ordinary analysis continues.

The broader replay clock, source identity, output profile and cleanup tasks
remain open. Local file input still rejects upstream packet forwarding because
that transport lacks the required replay provenance.

Real native two-pass SIP-to-mTLS-MDF tests preserve the original SIP bytes, CIN
and physical timestamps. Real-time task expiry and revocation between passes
suppress later LI products while all four ordinary capture records remain.
Memory-only X3 tests use the established committed administrative-state fixture:
arrival order 1, 3, 2, 5 produces 1, 2, 3, 5 through physical EOF, including the
buffered tail, while later media remains rejected. Focused replay/media/callback
races pass three runs (4.436 s), as do response-before-request and accepted
callback finalization races (1.323 s) and actual pending-response cancellation
races (1.088 s). RADIUS processor/POI races pass three runs (47.985 s), and its
allocator/deadline races pass three runs (4.167 s).

Tap configuration races pass three runs in both ordinary and LI builds,
including all seven protocol entry points. Source pass-identity races cover
failed activation, cancellation and late acknowledgments. The full LI package
race suite passes (45.867 s). Operator documentation and both translations are
updated; manual validation and every edition build pass with all 6,427 current
messages translated, followed by desktop/mobile rendered review.

Required `make test`, `make build-matrix` and `make verify-no-li` pass with the
existing overlay for unrelated event-schema drafts. Full ordinary processor and
source races pass (19.982 s / 4.347 s). The full LI race run passes source
(3.740 s) and the other processor tests, but reports one packet-order assertion
in the existing central continuity fixture (`typed-true/dedup-true`, expected
sequence 3, observed 2). That fixture uses a real 50 ms duplicate-comparison
window; its isolated race run passes three repetitions (30.032 s). This result
is recorded rather than weakening the configured window or treating processing
speed as a new acceptance requirement. CUDA link execution remains unavailable
on this builder. The unrelated event-schema drafts remain untouched.


### Reachable offline reader cleanup after close failure

A failed cursor close now returns a typed `OfflineCleanupError` retaining its
single cleanup owner. Wrapped and joined failures remain reachable with
`errors.As`; retries serialize ownership and visit a repeated owner only once per
operation. A successful retry releases descriptors and reservations without
erasing the original source failure. A failed retry keeps both the owner and
its charge. There is no global cleanup registry or multiplied reader budget.

Constructor, preflight, source-order streaming, merge, sorting and locator paths
retain failed cursor ownership. Sequential input retains at most one failed
reader; merge keeps its existing source bound. Locator preparation also retains
reader cleanup in the returned operation owner and retries it before closing the
backing registry, avoiding a registry join waiting on that same retained scan
lease. Existing storage cleanup owners retain their original accounting.

Hunter generation completion and local tap source errors keep the original
terminal error tree. They retry after the checked runner joins and again at
joined shutdown; local source also retries after its final worker join. Failed
preactivation cleanup remains reachable. Concurrent Stop and external retry
calls cannot double-close an already settled owner or close a reader before its
producer has joined. Later input corruption still preserves prior accepted
records and the original source error.

Focused core cleanup races pass three runs (6.828 s), and full capture/offline
races pass (22.079 s / 11.713 s). Hunter focused cleanup races pass three runs,
with affected lifecycle races also passing. Local source focused cleanup races
pass three runs (1.097 s), full source races pass (3.050 s), and LI offline/Stop
compatibility races pass (1.183 s). Independent ownership review found no
additional defects. The broader all-path cleanup/reservation verification rows
remain open.

Required `make test`, `make build-matrix` and `make verify-no-li` pass with the
existing unrelated-schema overlay. Full hunter capture/local source ownership
races pass (6.344 s / 3.819 s). Supported role and LI build partitions compile
and vet; CUDA link execution remains unavailable on this builder. No manual
content, configuration defaults or dependencies change in this increment.


### Mail cleanup workers and encoded forwarding metadata

Legacy SMTP, IMAP and POP3 trackers now own explicit cleanup-worker stop/done
signals. Stop closes admission, joins the worker and releases session-map
backing. Concurrent and repeated Stop calls join the same worker; a stopped
instance cannot retain fresh sessions. Deterministic tests use a distant cleanup
tick and explicit completion signals rather than goroutine-count or timing
performance assertions. Separate pass instances retain no prior session state.
Existing session limits, expiry clocks and the independently joined native mail
processor remain unchanged. Focused lifecycle races pass five runs (1.047 s),
full email races pass (1.437 s), and LI lifecycle compatibility races pass three
runs (1.152 s). Aggregate mail payload/metadata accounting remains open.

Forwarding reservations now include encoded queued metadata as a fourth retained
byte span alongside original, analysis and separately cloned protocol packet
bytes. Shared or overlapping backing storage is charged once and remains
reserved until its final lease retires. Existing public reservation APIs remain
compatible; new metadata-aware calls use the same configured allowance, credit
and release owners. Oversized metadata on a one-byte packet is refused before
queue admission. Disk replay transfers its existing conservative serialized
credit to exact retained spans without adding a budget or default. Encoding
scratch, parsed metadata object graphs and parser ownership remain separate.

Payload budget, pipeline and hunter forwarding races pass three runs (1.102 s,
1.128 s and 21.497 s), including metadata refusal, shared/overlapping arrays,
route transfer, blocked-send cancellation, encoding failure, RADIUS clones and
disk replay. Independent review found no substantive ownership or credit issue.

Finite local input also includes encoded metadata in its raw/derived coexistence
check. A record whose retained spans cannot fit fails explicitly rather than
waiting for its own raw reservation forever. Feasible records retain cancellable
backpressure and partial-batch flushing. Native collector and actual tap PCAP
fixtures derive the exact raw-plus-encoded-metadata allowance; they preserve raw
aliasing, all accepted records, zero drops and zero retained ownership at EOF.
Metadata-less injected products retain their actual raw-only cost. Source races
pass three runs in ordinary and LI builds (7.172 s / 7.181 s), and the tap
integration races pass three runs in both builds (1.073 s / 1.180 s).

Operator documentation and Catalan/German translations clarify the allowance's
scope. Manual validation and every edition build pass with all 6,427 current
messages translated; rendered desktop/mobile review passes and generated
manual output is cleaned.

### Lossless offline packet provenance compatibility decisions

The local reader/envelope path already retains physical file argument, section,
interface and record identities, original/effective timestamps and missing-time
provenance. The raw protobuf/spool projection does not. The following decisions
apply before changing that representation; they do not enable a new accepted
configuration option or claim that raw replay already preserves these facts.

The representation uses a closed, versioned optional raw-packet sidecar with
checked seconds/nanoseconds timestamps, explicit physical timestamp availability,
original/effective capture facts, file argument/section/interface/record identity
and the original file capture epoch. Existing fields stay compatible; unknown
legacy facts remain distinct from known epoch zero.

An independent offline-provenance version is negotiated at registration and
applicable stream-readiness boundaries. Packet-view profile versions are not
repurposed, and support is not advertised before the complete path works. A
legacy offer receives no new selected control fields, preserving legacy live
traffic. Required lossless file input refuses capture or dequeue when any hop
selects zero. Relays, upstreams and subscriptions preserve the selected support
and original provenance rather than stripping the sidecar or relabeling its file
epoch to fit an unsupported route.

Sender retention requires a packet-spool checkpoint version beyond existing
v1/v2, durably fenced before any sidecar bytes can reach active or orphan storage.
Fencing only after appending a record would let a prior binary recover an
unknown-sidecar orphan after a crash. The upgrade preserves the immutable
producer anchor, capture/session identity, sequences and retained bytes; epoch
rotation retains the required provenance version. Receiver custody similarly
requires a checkpoint version beyond existing v1: version and receipt/retention
state must commit atomically, or the writer must fence before any independently
recoverable bytes. An uncertain upgrade cannot authorize a sidecar write. Prior
binaries must refuse before replay, dispatch or retirement, preserving records.
Existing sidecar-less stores remain readable without inventing historical facts.

Receipt canonical signing inputs and legacy vectors remain unchanged:
deterministic whole-batch hashing already authenticates additive sidecar fields.
Tests must prove sidecar tampering changes the custody digest. Packetwire and
envelope decoding reconstruct checked original/effective CaptureInfo, rather
than only presentation metadata. Physical replay facts remain separate from
trusted local source kind and current selection authority; sidecar presence
cannot grant capture permission or revive historical selection. Existing record,
transport and retention owners bound sidecar data.

Qualification covers duplicate file arguments, reset interface identifiers
across sections, compressed inputs, backward time, known epoch zero, wide and
missing timestamps, old-peer refusal, unchanged legacy live traffic, restart and
downgrade refusal. Both unrelated event-schema draft files remain untouched.

The time contract has three checked axes with independent availability: original
physical time, effective analysis time and retention high-water. Every consumer
of a newly accepted profile must use the appropriate checked accessor, including
LI, PCAP, call correlation and remote display; accepting a sidecar and then
reading fallback `TimestampNs` zero would still lose the facts. Existing sink
bounds remain enforced: a classic-PCAP sink may explicitly reject a wide time
rather than substitute epoch zero.

Reassembled TCP/SIP products contain synthesized headers and reconstructed
content. They cannot claim that their emitted bytes are one physical file
record. A sidecar must distinguish an observed original from a derived product
with representative origin and no single original, or refuse that representation.
Unknown contributors remain unknown rather than becoming a fabricated complete
origin set. Timestamp synthesis alone does not describe packet reconstruction.

Any preparatory internal helper must leave legacy wire encoding unchanged and
reject sidecars at unsupported external/durable boundaries. The coherent enabling
increment must include negotiation, decoder ownership, both downgrade fences
and relay behavior together; adding an accepted flag alone is insufficient.


Required `make test`, `make build-matrix` and `make verify-no-li` pass for the
mail/metadata increment with the existing unrelated-schema overlay. The earlier
broad run exposed the metadata-aware finite coexistence omission and outdated
raw-only fixture budgets; those related issues are corrected and the final run
passes. One unrelated fixed-port integration startup collided on localhost
50066; its unchanged isolated test passes and the final required suite also
passes. Supported role/LI partitions compile and vet; CUDA link execution remains
unavailable. Neither dependencies nor configuration defaults change.

### Preparatory offline provenance codec and unsupported-profile fences

The raw packet schema now has a closed, versioned optional file-provenance
sidecar and explicit internal codec/adapter entry points. Exact seconds and
nanoseconds preserve known Unix epoch zero, available Go zero, wide dates and
missing physical timestamps independently of synthetic effective time and
observation high-water. Checked accessors reject contradictory packet headers.
File argument, section, interface and record identities survive the internal
round trip, including duplicate paths and an original file epoch distinct from
the transport epoch. An unavailable file epoch remains unavailable after decoding
and re-encoding. Legacy facts are not fabricated from absent sidecars.

Physical originals with transformation recipes remain distinct from reconstructed
products with representative metadata and unknown contributors. Decoding imports
no local backing locators, complete encapsulation scope or source-kind authority.
The separate legacy RADIUS timestamp bounds remain enforced. Default production
encoding is unchanged; this increment advertises no capability and enables no
new network or durable format.

Current packet-view profiles reject any sidecar presence, including empty typed
messages and unknown raw field tags, before processing or acknowledgment. Sender
spool admission rejects before sequence allocation, expiry or orphan cleanup;
active and orphan recovery preserve unsupported record bytes and checkpoints.
Receiver custody scans packet field headers before decoding a sidecar subtree.
Receipt signing inputs remain unchanged, and whole-batch digest tests prove that
sidecar mutation invalidates an existing receipt.

Overflow construction and Close preflight the complete old file set before
removing anything. Read preflights before payload-credit admission, so even a
terminal admission refusal cannot erase an unsupported record. The streaming
scanner uses fixed scratch space and two bounded message levels rather than a
payload-sized allocation. Refusal returns zero settlement and preserves the
read cursor, ledger and stored evidence; malformed legacy stale files retain
their existing cleanup behavior.

Full packetwire races pass three runs (1.028 s), adapter races pass three runs
(1.152 s), and final exact-time/scope/immutable-owner adapter races pass three
runs (1.045 s).
Sender spool, receiver custody and overflow races pass three runs
(1.268 s, 2.086 s and 1.143 s). Actual processor ingress and subscriber refusal
races pass three runs (1.059 s), including atomic mixed-batch refusal under both
packet-view profiles. Broad file identity, output and replay rows remain open:
negotiation, downstream time consumers, complete scope handling, relay behavior
and prewrite downgrade fences must precede external admission.

Required `make test`, `make build-matrix` and `make verify-no-li` pass on the
final reviewed code using the existing unrelated-schema overlay. Independent
reviews cover packetwire/stream bounds and adapter identity/authority behavior.
Supported role and LI partitions compile and vet; CUDA link execution remains
unavailable on this builder. No manual content, dependencies, configuration
defaults or unrelated event-schema drafts change.

### Internal durable provenance preparation

Sender retention and receiver custody now expose explicit internal format
preparation. A separate checkpoint transaction permanently selects the supported
sidecar version before sidecar bytes can be published. Sender checkpoint v3
retains the immutable initialization anchor and any rotated session/epoch;
receiver checkpoint v2 retains existing session history and receipts. Preparation
does not require an empty store or rotate capture identity. Legacy stores remain
at their existing formats until explicitly prepared. Version zero is a no-op
only for an unprepared store; a prepared owner cannot downgrade.

Preparation reports the existing NotCommitted, Uncertain and Committed outcomes.
An uncertain owner remains frozen until reopen, which validates whichever
checkpoint actually reached durable storage. A committed error retains the
prepared state and same-version retry is idempotent. Subsequent rotation, ACK,
processing, loss and retirement operations preserve the selected format even
after all payloads drain. Prior strict checkpoint decoders refuse the new format
before replay or collection, including sidecar orphan recovery after a crash.

Prepared owners validate closed sidecar framing before protobuf allocation and
exact packet facts after their existing decode bounds. The shared raw validator
walks a fixed, nonrecursive schema, rejects duplicate singular fields, unknown
sidecar fields, wrong wire types, noncanonical encodings and scalar overflow,
and allocates no payload or sidecar. It adds no new operational size, depth or
message-count limit. Existing custody byte/message/depth constraints and signed
wire validation remain active. Invalid prepared records preserve their evidence;
legacy profile-zero admission and recovery guards remain in force.

An internal integration fixture carries native file facts through sender
retention, sender restart, receiver custody, receiver restart and pending replay.
It preserves wide dates, known Unix/Go zero, missing physical time, synthetic
effective time, observation high-water, file argument/section/interface/record
identity and the original file epoch independently of the transport epoch.
Receipt digests remain identical; ordinary decoding still refuses these packets.
Selective sender ACK and receiver processing release payload ownership while
retaining the prepared format. This adds no production caller, capability
advertisement, flag or external admission path.

Sender admission checks closed metadata before cleanup, then applies packet
recipes only after both the original and identity-assigned encoded product fit
the configured record limit. Oversized records retain the established exact-loss
accounting without payload decoding. Tests cover both size boundaries, fitting
malformed payloads and oversized malformed metadata. Existing duplicate-receipt
tests now compare protobuf contents with `proto.Equal`, avoiding reflection-cache
state differences exposed by the added read validation; receipt behavior is
unchanged.

Full sender-spool races pass three runs (1.327 s), receiver-custody races pass
three runs (2.187 s), and the additional uncertain-old checkpoint recovery races
pass three runs in private/encrypted modes (1.038 s). Packetwire races pass three
runs (1.124 s); final structural/header tests retain large borrowed inputs and
input immutability checks, without allocation-count performance gates. The
sender/custody restart integration races pass three runs (1.088 s), and full
packet-forwarding control races pass three runs (2.555 s). Independent reviews
cover both storage owners; broad external provenance/output rows remain
open.

Required `make test`, `make build-matrix` and `make verify-no-li` pass for the
final code with the existing unrelated-schema overlay. Supported role and LI
partitions compile and vet; CUDA link execution remains unavailable. No manual
content, dependencies, configuration defaults or unrelated event-schema drafts
change.

### Internal downstream file carriers, scopes and clocks

Scoped-call analysis carriers now preserve every supplied protobuf field and
unknown byte sequence. They borrow immutable batch-owned payloads, recipes,
provenance and annotations rather than copying generated synchronization state
or cloning raw data. Only metadata is separately owned before replacing its SIP
Call-ID with the private analysis key. Original public identifiers and capture
facts remain unchanged; descriptor-wide coverage guards future field additions.

An explicit internal processor-source conversion uses the checked offline
adapter while keeping SourceGRPC and leaving media/RADIUS trust unset. Default
conversion and the production custody runner still refuse sidecars. The explicit
batch adapter now rejects unknown packet-field shadows before conversion, so
hidden raw field 4 cannot bypass the typed file contract.

Custody observation handling prevalidates transport identity, sequence,
cardinality and every packet before changing counters or clocks. It preserves
existing historical restrictions and forces file observations historical even on
a connection marked current. Supplied exact effective time and observation
high-water availability survive independently of legacy nanosecond placeholders.
File records neither allocate transport watermark entries nor invent unavailable
high-water. Legacy records retain their existing session watermark and epoch-zero
behavior. Authorization and delivery deadlines continue to use their existing
wall/run clocks.

Owned enrichment gives explicitly decoded remote file facts separate replay
timelines and namespaces, including duplicate file arguments, sections and known
interface zero. It uses the physical file epoch without substituting the
transport epoch. Cross-owner sharing requires the existing trusted-origin signal
and valid bounded source identity; untrusted or incomplete origins remain
owner-isolated. An unavailable file epoch remains unavailable. Reconstructed
representative bytes cannot claim complete physical encapsulation or IP-version
facts; a retained original record remains authoritative for recipe-backed views.

Before detector invocation, the locally decoded analysis packet receives its
exact effective capture timestamp. This prevents the detector's own observation
from advancing a known Go-zero or negative file clock to a legacy epoch-zero
placeholder after explicit high-water handling. Shared source envelopes and wire
carriers remain immutable. The integration fixture connects explicit source
decoding, custody clocks and owned enrichment, proving cache isolation and expiry
with wide/known-zero/missing timestamps and backward records.

Normal/LI scoped-carrier races pass three runs (1.046 s / 1.053 s), adapter races
pass three runs (1.212 s), and source races pass (3.027 s). Final custody clock
races pass three runs (1.066 s); enrichment races pass three runs in ordinary and
LI builds, including the final origin-isolation regressions (1.072 s). Processor
LI replay/carrier/clock integration races pass three runs (1.951 s), including
actual replay output and response/finalization ordering. Independent reviews
cover identity, history, scope and carrier ownership. External negotiation,
remaining downstream time consumers and broad provenance/output rows remain open.

Required `make test`, `make build-matrix` and `make verify-no-li` pass on the
final code with the existing unrelated-schema overlay. Supported role and LI
partitions compile and vet; CUDA link execution remains unavailable. No manual
content, dependencies, configuration defaults or unrelated event-schema drafts
change.

### Exact-time downstream consumer preparation

Checked consumer projections now distinguish effective analysis/display time
from represented capture output. Timed originals retain physical capture time,
lengths and interface; explicitly untimed originals use only the effective
synthetic timestamp while their missing physical time remains unchanged.
Representative derived records use effective capture information matching their
emitted bytes. Legacy nanosecond zero retains its existing Unix-epoch meaning.
Closed-header errors and hidden provenance fields refuse projection without
fallback; full recipe validation remains the profile-admission responsibility.

Unified, per-call and rotating PCAP consumers use those projections. Exact NULL
link type zero is available independently of legacy omitted-link fallback.
Incompatible links and unrepresentable classic-PCAP times refuse output before
successful sink admission or duplicate settlement. Session output retains one
shared lifecycle barrier for legacy and exact writes.

Call aggregation and correlation use effective time and supplied observation
high-water only under an existing private replay-clock owner. File packets cannot
create an owner implicitly or fall back to live wall-clock retention. Mutation
checks preserve the original owner across retirement/replacement. Known Go-zero
retry deadlines and RTP arrivals are distinguished from unavailable values.

Remote display, raw SMS parsing and explicit internal event analysis consume
checked effective capture facts without changing source trust. Displayed raw
bytes retain their represented link and lengths; recipe-backed RADIUS analysis
uses the effective view. Remote file call/SMS/RTP retention remains explicitly
refused until an isolated scoped owner is implemented. Public monitoring streams
continue to reject offline sidecars before analysis state is created.

This increment does not enable negotiation, change default wire encoding or
complete the broad provenance/output tasks. Remaining prerequisites include
authoritative LI/learned-media time consumers, processor RADIUS scope handling,
complete source/output projection, remote scoped retention and coordinated
peer/relay/subscription readiness.

The next call-scope increment must separate per-record correlation namespace
from joined pass/session clock ownership. Mixed file arguments and interfaces
must not allocate an unbounded clock registry or collide with raw live Call-IDs.
Reliable stream disconnect is not file EOF: owner retirement requires an ordered
consumer boundary, while ordinary processed-record checkpoints retain the owner.

Shared projection races pass three runs (1.146 s). Full VoIP races pass
(17.264 s); correlation, replay-clock and completion-monitor races pass three
runs (1.828 s). Remote package races pass (2.880 s), with affected LI cases and
NULL/recipe-backed RADIUS regressions also passing three runs. Final affected
PCAP, session-output, auto-rotate and duplicate-admission races pass three runs
in ordinary and LI builds (processor 4.180 s / 4.752 s). Actual sink tests cover
physical and synthetic timestamps, represented lengths, exact NULL, explicit
wide/Go-zero refusal, mixed-link refusal before rotation, unchanged legacy zero
behavior and initial-open failure followed by a successful different-link retry.
Independent reviews cover time availability, writer lifecycle and link-state
rollback. Required `make test`, `make build-matrix` and `make verify-no-li` pass
on the final code with the existing unrelated-schema overlay. Supported role
and LI partitions compile and vet; CUDA link execution remains unavailable.
This increment changes no manual content, dependencies, configuration defaults
or unrelated event-schema drafts.

### Physical capture authority and isolated RADIUS replay ownership

The physical capture-time accessor distinguishes an available original from
synthetic replay time and a representative reconstruction. LI packet entry
validates the complete represented view and refuses missing physical time or
representative origins before callbacks or output ownership. SIP analysis uses
the checked effective view; LI delivery retains physical time. Actual TLS MDF
output preserves known Go-zero, Unix epoch, current and wide timestamps in the
existing legacy timestamp layout, and task revocation still prevents output.

Signed media and LI capture checks use physical time independently of effective
analysis time and retention progress. Display snapshots pass their exact time
directly into proof validation instead of encoding and decoding `UnixNano`.
Existing signed-nanosecond bounds reject unsupported dates explicitly; their
wrapped aliases cannot enter an authorized interval. Current task expiry,
generation, signature and revocation checks retain their wall-clock boundaries.
No additional dynamic sidecar is retained by asynchronous display snapshots.

BPF subscriber filtering now preserves every immutable batch field, including
origin/session, transport epoch, policy, learned versions and unknown future
fields. Only the filtered packet list is separately owned. Packet, sidecar and
payload owners remain borrowed until the existing subscriber acceptance clone.

Processor file RADIUS analysis validates the entire batch's exact facts and
decoded owners before changing protocol state or allocating replay owners.
Imported RADIUS claims are reanalyzed observationally without a matcher; file
facts do not establish capture authority or promote transport trust. Effective
views support raw, NULL and recipe-backed records. Original missing time remains
unavailable for request inheritance. Wide or absent signed-wire timestamps stay
on the exact local observation and presentation path rather than becoming a
wrapped RADIUS annotation.

Independent file passes need independent clocks and ingress epochs. Transaction
scope keys alone cannot provide this: a future date in one capture must not
expire another capture, and native replay reset must not rotate an independent
file owner's observation identity. Opaque parent-bound replay owners provide
separate clocks under the existing shared candidate, suppression and byte limits.
Their descriptors, identity strings, lookup backing, ingress and copied ports
remain charged even with no candidates. Pressure preserves those reservations
and anchors suppression on each affected owner's own known high-water. Unknown
time stays unknown until that owner receives progress.

Capture time never supplies missing retention progress. A timed request keeps
its exact physical first-seen time while expiry follows the existing owner clock.
A response or retransmission preceding that physical request taints the
transaction instead of inheriting from its future. Retired handles clear charged
identity backing and detach their parent safely, even when stale handles remain
reachable; identity reads and retirement are synchronized.

Files and interfaces in one pass share its clock; unrelated ingress continuity
or physical pass identity selects a separate owner. Legacy live/native replay
reset cannot erase explicit file owners, their counters or their request state.
Retirement rejects stale and foreign handles, removes only that owner's state
and preserves cumulative counters. Lookup removal requires a joined caller
boundary; disconnect is not such a boundary. Network profile admission remains
closed until coordinated readiness and session retirement are implemented.

Shared physical-time accessor races pass three runs (1.157 s). Actual MDF,
authority, SIP-view and BPF consumer races pass three runs in LI builds (4.251 s),
including current expiry/revocation and physical-versus-effective interval
inversion. The complete RADIUS core race suite passes three runs (1.247 s).
Final file/owner/chronology races pass three runs in ordinary and LI builds
(processor 1.892 s / 1.903 s), and broader existing RADIUS races pass once in
both builds (processor 1.315 s / 63.912 s). An earlier three-repeat legacy LI
selection reached its aggregate 180-second harness timeout; its final single run
and focused three-repeat regressions pass. No product performance gate was added.
Independent reviews cover authority, resource accounting, clock ownership and
retirement. No manual content, dependency, configuration default or unrelated
event-schema draft changes.

Required `make test`, `make build-matrix` and `make verify-no-li` pass on the
final code with the existing unrelated-schema overlay. Supported role and LI
partitions compile and vet; CUDA link execution remains unavailable. The broad
offline provenance/output rows remain open. Their enabling path still needs an
explicit lossless processing projection, annotation-only refresh of file owners,
prepared-custody decoder selection, isolated call/session retirement and coherent
peer, relay and subscriber readiness. Native RADIUS wire annotations must use the
same timestamp representability guard before exact file projection is enabled.

### Lossless internal file processing and prepared custody consumers

An explicit local processing profile now projects mixed file and legacy
envelopes without removing checked file facts. Batch identity, policy, stats and
optional counter availability share the existing construction path. The external
packet encoder refuses the selected profile rather than silently downgrading it;
no peer, relay or subscriber capability is advertised by this increment.

Original and representative records retain their checked representation on the
normalized source owner. A time-derived original without a reconstruction recipe
must remain original: deriving its representation from `Derived` alone changed
physical PCAP time into effective analysis time. Exact projection now preserves
that distinction and rejects unknown or contradictory supplied representations.
Recipe-backed records retain immutable physical bytes and effective analysis
views independently.

Prepared enrichment validates the complete batch, its canonical decoded scopes,
exact times, original/effective bytes and recipe agreement before changing
metadata or detector state. Default enrichment rejects file sidecars. Explicit
scoped and ordinary detector observations use only supplied retention progress;
an unavailable high-water cannot be inferred from effective packet time. State
classified before the first known replay observation is cleared conservatively
when that observation arrives, including timestamps preceding Go zero. Other
known timelines and subsequent unavailable-progress records retain their state.
Live classification retains its existing concurrency behavior.

Annotation refresh decodes the whole batch before publishing any annotation
change. It preserves exact capture/provenance, physical byte owners and local
RADIUS observations, including their independent request timestamps and
validation errors. RADIUS annotations with unavailable or unrepresentable signed
wire times remain local; malformed provenance, capture metadata or bytes still
fail. Existing signed filter/evidence fields are preserved. Native normalization
uses the same representability helper, and recipe-backed RADIUS verification uses
the effective view while output retains the physical record.

Custody decoding selects only the store's committed durable profile. The real
pending-record worker can recover that profile after restart and process a file
record through typed DNS events and physical PCAP output. A checked processing
result prevents conversion, preparation and selected PCAP admission refusals
from being checkpointed as processed. Whole-batch facts are checked before early
processing hooks or the no-output return; lifecycle releases still run on refusal.

Prepared event consumption validates every record before taking duplicate
ownership. File observations use exact effective views and typed packet events;
legacy records retain the established consumer. Claims settle only on actual
runtime acceptance. Missing retention progress is explicitly refused before
event state changes while packet-only PCAP remains usable without event progress.
The preparatory event API binds the runtime's existing replay timeline to one
checked ingress/session/physical-pass owner. It checks the whole batch before
binding; another owner is refused before pipeline hooks or packet output.
Files and interfaces within the same pass share that timeline. Native replay,
unscoped progress/EOF and reset cannot enter or rotate a bound prepared timeline.
The binding ends with runtime closure; it is not a substitute for independent
joined event owners for arbitrary capture sessions.

File SIP/RTP call processing and external packet sinks remain
visibly refused until their lifecycle and readiness paths are complete. Durable
refusals retain the original pending record.

The broad provenance, clock, offline output and qualification rows remain open.
Remaining integration includes joined call/session retirement, independent event
owner lifecycles, complete protocol-owner separation of capture time from
retention progress, and coordinated peer, relay and subscriber readiness.
No manual content, dependency, configuration default or unrelated event-schema
draft changes are part of this increment.

Complete adapter/source, detector/enrichment and event-analysis race suites pass
three repetitions in ordinary and LI builds. Tests cover actual file sidecars,
known Go zero and Unix epoch, wide dates, unavailable physical time, unknown
retention progress, backward observations, original recipe views and mixed
legacy records. Barrier tests preserve live detector concurrency; shared-clock
tests clear pre-clock state when another retention user supplies the first known
observation without resetting that shared clock.

Processor integration exercises real committed-store restart, pending dequeue,
typed DNS sinks, physical PCAP bytes/time and completion checkpointing. Refused
call lifecycles, packet subscribers, unknown event progress, unsupported PCAP time,
malformed facts and unrelated replay owners leave pending custody intact and
avoid accepted output. Whole-batch and annotation suffix tests reject partial
state changes. Existing native, duplicate-consumer, idle and custody-observation
paths remain covered in both ordinary and LI race selections.

Final required `make test`, `make build-matrix` and `make verify-no-li` pass with
the existing unrelated-schema overlay. Supported ordinary and LI role partitions
compile, test and vet; CUDA link execution remains unavailable. The final broader
processor race selection passes three repetitions in ordinary and LI builds
(2.021 s / 2.024 s). Checklist accounting remains 213 checked and 116 open: this
increment completes internal prerequisites without claiming the broader offline
output or coordinated-readiness guarantees.

### Joined internal file-call ownership

An internal prepared capture handle now owns one file pass in a processor. The
handle is installed before call processing begins and is the only admission for
that pass. Whole-batch physical facts and event-runtime compatibility are
checked before constructor publication. The prepared composition refuses
unowned file or native replay work before sinks, including after retirement;
ordinary live inputs remain available. A processor has one prepared owner for
its lifetime. Finishing it cannot reopen retained call generations or rotate
the fixed event timeline. Independent prepared capture lifecycles remain future
work.

Correlation namespaces distinguish file arguments, paths, PCAPNG sections and
interfaces, observation domains, ingress sessions and physical epochs. They
normalize display/backend and packet-layer fields that may differ between SIP
and its media. Every member file shares its parent's existing bounded replay
clock rather than allocating a clock per namespace. The aggregator, correlator
and completion monitor accept namespace and clock ownership separately and
recheck active ownership at mutation. Raw live Call-IDs are scoped in this
composition, including values resembling internal keys. Public packet IDs
retain their original spelling. Unknown progress remains unknown; the first
known observation anchors private retention state without changing exact
display times or manufacturing expiry progress.

Only one synchronous batch may enter a handle at a time. Overlapping attempts
return a retryable unsettled result. Admission covers packet consumers, payload
releases and after-processing callbacks. Finish seals admission before checking
joined work and is safe to call from a callback: it returns unsettled instead
of waiting for itself. A retry finalizes only its child call writers and
lifecycle entries, leaving live siblings open. It finishes the matching event
timeline, flushes dispatcher and packet outputs, waits configured upstream
event custody, retires an existing RADIUS owner without allocating one, and
releases pass clock state. Failure retains sealed ownership for retry.
Successful and abandoned handles detach their processor and identity backing;
shutdown joins accepted work and abandons an incomplete pass without claiming
successful EOF.

Explicit handle processing returns actual analysis, correlation, lifecycle and
per-call writer refusals. Failed output claims remain retryable while
independent consumer receipts remain accepted. A deterministic failed-directory
test repairs the sink and verifies that retry writes exactly one physical
packet. Legacy writer no-op behavior remains unchanged. Call analysis uses
exact effective time; per-call PCAP output retains original physical bytes and
capture time, including when effective time lies outside signed nanosecond
range. Packet-only call processing does not invent absent retention progress.

Prepared file calls remain internal. Default unowned call processing, raw
packet subscribers and packet upstream forwarding still refuse the file
profile. Correlated status cannot export the private scoped identity through
its existing unprepared format, including after handle retirement. Imported
prepared handles also refuse LI-enabled processors until logical replay
identity and joined delivery callbacks are supplied. This does not restrict the
existing native repeated LI tap path: actual repeated SIP/RADIUS MDF delivery,
current revocation and expiry, private media draining and lookup-only
non-renewing logical correlation remain verified. Native per-file media
isolation within one pass is still pending and is not enabled by the central
call namespace work.

The broad clock, provenance, replay-output and coordinated-readiness rows
remain open. Reliable session retirement still needs a durable ordered boundary
behind accepted batches; disconnect and ordinary processed-record checkpoints
do not supply source EOF. No manual content, dependency, configuration default
or unrelated event-schema draft changes belong to this increment.

Whole VoIP and event-analysis race suites pass three repetitions in ordinary
and LI builds. Namespace/clock, monitor, scope-family and RADIUS owner lookup
race regressions also pass. Final processor prepared-call and related
replay/correlator race selections pass three repetitions in ordinary and LI
builds. Barrier tests join reentrant processing callbacks, detached finalizers
and accepted callbacks during shutdown before consumer closure. Actual output
tests cover four file contexts, forged raw live IDs, unavailable progress, wide
effective timestamps, original PCAP bytes/time, stale or foreign handles,
fixed-owner retirement, pre-start LI refusal and private status refusal. Native
repeated LI delivery and non-renewal regressions pass under race checks.
Checklist accounting remains 213 checked and 116 open; these internal
prerequisites do not complete the broader output and readiness rows.

Required `make test`, `make build-matrix` and `make verify-no-li` pass with the
existing unrelated-schema overlay. Supported ordinary and LI role partitions
compile, test and vet. CUDA link execution remains unavailable. Final
independent review findings about unowned replay interference, upstream custody
and retired call-generation reuse are resolved and covered by the
prepared-owner boundary.

### Ordered raw retirement compatibility decision

Reliable transport retirement will use a durable two-stage request and
completion boundary. A canonical retirement request seals its exact
source/session/epoch/ destination/ack-scope identity against new records and
new loss generations. Existing accepted content and the currently supported
duplicate loss receipt remain retryable. The worker processes accepted records
before joining configured output admission and flushes. Only then may a
separate store completion commit the retired tombstone and supply a signed
retirement receipt. Stream disconnect and cancellation leave the request
pending; they do not supply capture EOF.

Legacy custody checkpoints at versions 1 and 2 remain readable without
automatic migration. The first retirement request commits sticky checkpoint
version 3, which retains the independently selected offline profile at zero or
one. Older readers must refuse version 3; no writer downgrades it after
completion or profile preparation. Existing retired legacy sessions remain
valid. This adds no wire fields and changes no packet digests, signed receipt
inputs, destination binding or duplicate identities. All session/record/loss
and checkpoint byte limits and existing uncertain-publication barriers remain
in force.

Transport retirement does not terminate shared live Call-IDs, logical LI
correlations or an entire live parser domain. Session-specific capture/parser
EOF requires its own immutable owner. Processed records still release their
stored payload as before; this boundary does not claim reconstruction of
pre-crash analyzer state or incomplete protocol products. Selected file
provenance remains closed at network ingress until its independent lifecycle
and readiness paths are complete.

 ### Durable ordered transport retirement and output barriers

Raw receiver custody now persists a retirement request before waiting for any
consumer. The request seals the full immutable transport identity globally,
including across parallel streams and restart. Accepted batch/content receipts
and the supported duplicate loss generation remain available; newly appended
payload or loss coverage is refused. Pending controls become eligible only
after all accepted records are processed. Store completion is separate and
idempotent; no pending, uncommitted or uncertain mutation can supply a retired
receipt. Canonical retirement envelopes are checked before either first
acceptance or retired retries.

The existing single pending-record worker settles eligible retirements between
batches. Session descriptors use the store's configured session limit. Active
deferred consumers are checked without blocking the worker, so another session
can deliver required response evidence. Callback-to-reorder handoff acquires a
child lease before releasing the callback lease; the zero transition seals
retirement atomically. Reorder delivery handoff, refusal and discard settle the
lease exactly once. Local lease factories are excluded from packet and offline
projections and do not change replay classification, capture selection, LI
logical correlation, authorization or existing deadlines. This joins accepted
LI work through its configured delivery admission boundary, not an MDF socket
ACK.

The RPC waits without holding receipt-store or current-authority locks.
Cancelled or replaced streams leave a recoverable pending control; generation
and relay delegation are rechecked while waiting. Signed retired receipts are
generated only from committed retired state. Ordinary batch and loss receipt
behavior and central proxy routing remain intact. Receiver custody with an
external upstream remains refused by the existing ingress contract.

Output settlement flushes the event dispatcher, unified PCAP, nonterminal
per-call SIP/RTP files, rotating PCAP and configured TLS-keylog output. A
defensive internal event route also uses its existing source-custody boundary.
Per-call flush includes writers detached for resource finalization, returns
resource errors and leaves calls, logical correlations and completion hooks
unchanged. Keylog flush retains the first earlier output admission or sync
failure so a later successful write or rotation cannot conceal a dropped entry.
Memory-only key storage keeps its existing behavior; close and rotation share
the same synchronized owner. Raw worker per-call write failures now retain the
original pending batch instead of checkpointing a missing product; expected
finalized-call no-ops remain unchanged.

This transport boundary does not finalize shared live parser domains or calls,
recover pre-crash analyzer state from already processed payload, negotiate file
provenance or implement sender-side retirement. Session-specific parser/capture
EOF and complete reliable file output still need their own immutable ownership
and recovery contract. The broad provenance, replay-output, transport and
qualification rows remain open.

Private and encrypted receipt-store race suites pass three repetitions in
normal and LI builds. Tests cover old formats, sticky version 3, selected
offline formats, sealed duplicates, no-append admission, incomplete retirement,
restart, byte limits and every publication outcome, including a blocked commit
barrier. Actual authenticated receiver tests verify signed receipt withholding,
sibling processing while a lease is active, call preservation, PCAP bytes after
the flush boundary, idempotent receipts, cancellation, generation replacement,
pending control recovery and sink refusal. A failed per-call open retains
payload and pending retirement across restart; repaired output contains exactly
one packet. These receiver tests pass three race repetitions in ordinary and LI
builds.

Counter/lease, actual LI deferred-response cancellation, callback-to-reorder
handoff and complete reorder lifecycle race selections pass three repetitions.
Writer and finalization selections cover concurrent flush/write, detached
resource closure, reentrant callbacks and retained errors. Existing and new TLS
keylog races cover write/flush/sync/open failures, memory-only storage and
concurrent close/rotation, with no secret bytes added to errors. No manual,
dependency, configuration default or unrelated event-schema draft changes
belong to this increment. Checklist accounting remains 213 checked and 116
open.

The pending worker has one non-restartable runtime owner. Start and close share
its admission lock, so close cannot race a new wait-group registration or leave
an uncancelled replacement reading a released store. Concurrent start/close and
stale post-close start regressions preserve a clean shutdown. Retained detached
PCAP resource errors preserve their original error-chain identity.

Final affected processor race selections pass three repetitions in ordinary and
LI builds, including existing reliable paths and prepared-capture retirement.
Required `make test`, `make build-matrix` and `make verify-no-li` pass with the
existing unrelated-schema overlay. Supported role and LI partitions compile,
test and vet. CUDA link execution remains unavailable. Independent reviews
cover the durable seal, commit outcomes, duplicate retry authority, worker
fairness, callback-to-child handoff and nonterminal output resource joins.


### Sender retirement compatibility decision

A producer will durably seal its exact spool identity and final sequence only
once native production joins. Existing records and exact losses may still drain;
no wire retirement request is sent until all ordinary custody has settled.
Checkpoint version 4 records requested and confirmed retirement, independently
of the selected offline profile. Legacy versions 1 through 3 remain readable and
unchanged until explicit sealing. Older readers refuse version 4; preparation
and rotation never downgrade it. A version-4 epoch can rotate only after verified
retirement confirmation; the fresh identity retains version 4 but starts with
neither retirement flag set.

The new retirement contract needs explicit reliable-stream readiness selection.
Existing version-1 receipts from older receivers do not prove deferred consumer
and output settlement. New reliable open/control fields offer and select session
retirement version 1, and a nonzero version in retired receipts is covered by the
existing domain-separated signature. Version-zero signing inputs remain exactly
unchanged. Selection is fixed for a stream; retirement messages do not renegotiate
it. All relays on a retirement-enabled route must understand this negotiation and
preserve the central signature. Finite reliable capture requests this contract
before input activation and refuses an unsupported route. Existing ordinary live
streams retain version-zero compatibility unless they explicitly request the new
contract. File-provenance negotiation remains a separate, closed capability.

Only the existing payload sender issues retirement controls. It bypasses data
pause and pacing for control, verifies the complete envelope and canonical signed
receipt before local confirmation, and does not count retirement as packet/loss
ACKs. Cancellation or lost confirmation preserves the sealed identity for retry;
payload-only replacement under the existing registration must preserve policy
owners and authorization deadlines. A receipt never grants parser EOF or renews
logical correlation or capture authority.

The sender now seals its joined producer durably, drains ordinary payload and
exact losses, and uses its existing sole wire sender for retirement. A signed
version-1 retirement receipt is required before local confirmation or a new
capture epoch. Canonical validation and expected-state checks precede all local
confirmation and flow changes. Retirement controls bypass packet pause and
pacing, do not advance packet/loss counters, and leave the confirmed sender parked
until its owner joins it. Old receipt signatures and ordinary live readiness
remain compatible. Receiver-store admission also refuses open-only negotiation
fields before allocation, duplicate handling or durable publication.

Sealed payload transport can be replaced under the original registration without
renewing capture authority. Finite settlement must release the payload replacement
gates while waiting for confirmation, so a lost confirmation can recover during
both final completion and a pass transition. A separate transition owner prevents
concurrent callers from settling one epoch and rotating another. Registration
ownership is rechecked before rotation; a successor's admission does not inherit
the operation deadline as its lifetime.

After sealing, failure of the shared registration or heartbeat/control owner is
terminal for the invocation. It preserves recoverable custody and cannot create
a fresh registration lifetime; only payload transport can retry under the
existing owner. Stale callbacks retain generation fencing, ordinary unsealed
reconnection remains available, and initial output-only recovery may establish
its first registration. Both predecessor and failed-successor callbacks join
outside the policy gate before a replacement is published.
Durable sealing and the actual registration RPC share a separate cancellable
admission gate. A reconnect paused in endpoint setup cannot cross a committed
seal and acquire new registration authority; an already admitted RPC settles
before the seal can publish. Payload-only recovery does not acquire that gate.
Failed successor cleanup also joins the sole sender before its stream is closed.

Restart recovery of a sealed spool is output-only. The constructor authenticates
the existing checkpoint before deciding to skip file inspection; an unsealed
store is refused by that probe before payload recovery or orphan cleanup. Normal
source and configuration validation remains in force for fresh capture. Recovery
retains the same exclusive spool owner, requires the negotiated retirement route,
and drains or observes confirmation without opening an input, starting a packet
producer, rotating identity or applying capture policy. Its final status reports
retained output settlement without claiming a newly completed capture.

Sender and spool race suites pass three repetitions in ordinary and LI builds.
Coverage includes pause-independent retirement, exact loss and payload drain,
missing confirmation and same-identity retry, unsolicited/legacy/foreign/stale
receipts, invalid combined controls, negotiation refusal before readiness,
idempotent confirmation and unchanged packet/loss telemetry. Checkpoint recovery
tests cover private and encrypted stores, requested and confirmed state, legacy
versions, untouched unsealed orphans, corrupt retained payload, identity mismatch
and publication outcomes. Signed contract tests preserve fixed legacy signing
bytes and reject version tampering. Actual authenticated direct and proxy tests
qualify selection, unsupported peers, late renegotiation, central downgrade
refusal and legacy tombstone output-flush failure; their race selections pass
three repetitions in both builds.

The existing native repeated-LI implementation remains enabled. Actual two-pass
SIP and RADIUS MDF delivery, accepted media EOF drain and lookup-only correlation
replay regressions pass under the LI race detector. This verification does not
extend LI support to imported prepared-capture handles or complete per-file media
isolation within one pass. Those independent boundaries remain unchanged.

Actual hunter completion and two-pass tests withhold retirement confirmation,
exercise lost confirmation both before final completion and before rotation,
drain a corrupt source's accepted prefix through PAUSE, and retire empty input.
Restart tests delete the input before construction, verify both requested and
confirmed recovery, retain the original identity and leave capture counters and
new-capture completion unset. Constructor failures release the recovery lock;
structurally invalid capture configuration remains refused. An unsupported
retirement route cannot activate input. Connection regressions cover callback
joins, failed successor setup, transition serialization, post-settlement failure,
registration replacement, stale heartbeat callbacks, sealed shared-control
failure and the actual registration/seal admission gate. Focused selections pass
three race repetitions in ordinary and LI builds; full hunter, connection and
forwarding race suites pass in both builds.

Final `make test`, `make build-matrix` and `make verify-no-li` pass against the
completed implementation with the existing unrelated-schema overlay. Supported
ordinary and LI partitions compile, test and vet; CUDA link execution remains
unavailable. No dependencies, manual content or unrelated event-schema drafts
change in this increment. The complete replay-provenance/output and qualification
rows remain open: signed transport retirement does not grant session-specific
parser EOF or reconstruct pre-crash analysis. Checklist accounting remains 213
checked and 116 open.

### Native replay file isolation compatibility decision

Native tap and hunter SIP/RTP processing distinguishes physical file arguments,
PCAPNG sections and interfaces before TCP assembly, media association and
selection. One pass clock and the existing bounded processor/registry owners
remain shared; file children do not multiply configured call, endpoint or SIP
retention limits. Public SIP Call-IDs remain unchanged. Private selection,
registry, call-output and callback cleanup keys carry immutable file identity.
Logical LI correlation keeps its original identity and deadlines across passes.

Configured native routing domains additionally bind private file keys without
overwriting captured observation-domain facts. A fixed local-only domain value
and availability bit carry that owner into central output and SMS processing;
neither is serialized or used as authority. Complete prepared physical key bytes
remain unchanged. Domain wrappers are canonical and cannot be nested.

The shared internal physical-file key preserves the existing prepared-call
key bytes for complete facts, including numeric presence bits. Native unknown
node/session/epoch facts stay unknown; the input-file fact is required. Packet
IP version, encapsulation and backend/display interface names do not split SIP
from its media. These local keys supply correlation isolation, not authority.
No network, signature or durable-store format is enabled or changed by this
integration. Reliable file-provenance and parser EOF require their separate
recovery and output-publication contract.

Native TCP reassembly now separates file argument, section and interface before
interpreting bytes. Its stream key additionally preserves IP and ordered
encapsulation facts; changing a backend label cannot join another physical file.
UDP and reconstructed TCP SIP use the same private call and selection keys.
Endpoint association, delayed completion and selection-cache lookups carry that
key and the exact registry lifetime. Public packet and call-status Call-IDs keep
their original text, including strings resembling private keys.

Every finite native tap pass now owns per-file call-analysis children, including a
single pass. Children share their parent's replay clock and resource owners.
Physical callback keys, central output keys and native cleanup agree, including
identical physical facts routed through distinct configured domains. Finishing
one child cannot remove a sibling's endpoints, writer or selected identities;
parent EOF finishes all its children while leaving concurrent live calls open.
Native LI delivery retains private physical ownership and lookup-only logical
correlation on later passes; capture EOF does not finalize the logical CIN.

Local source normalization carries the fixed native domain independently of
captured scope. The same owner reaches UDP/TCP metadata observers before
orchestration, TCP injection, queued selection checks and central output.
Multipart SMS and response decisions preserve physical file and native-domain
identity even when a shared observation domain is known. Neither another file's
part nor another domain's response can complete or inherit selected state.

Call, endpoint and stream limits remain aggregate. Private key text is charged
under the existing SIP owner before retention, including checked endpoint
namespace extents for the configured per-call limit. Endpoint references borrow
the registry's one owned call-key backing rather than retaining equal temporary
copies on SDP updates. Scope backing shared by bidirectional TCP streams is
reserved once and released after both owners join. No new default, resource cap,
wire advertisement or durable format is introduced.

Actual tap command regressions exercise orphan media in another file, reused
arguments, same-named PCAPNG interfaces and sections, split TCP SIP across files,
and independent complete TCP dialogs. Central native tests verify eight distinct
file children, exact original packet bytes and timestamps, independent configured
domains, scoped EOF and live siblings. Selection and multipart SMS tests verify
physical identity, availability bits and exact registry lifetimes. Ordinary and
LI race selections pass three repetitions; complete processor suites pass in
both builds. Actual two-pass SIP and RADIUS MDF delivery and logical correlation
replay regressions retain the existing LI authorization and non-renewal checks.

The broad check exposed an existing hunter identity fixture race, reproduced
against committed code. Its initial subscription snapshot could still validate
the input after the fixture deliberately changed that input, causing a policy
preflight disconnect before accepted-prefix publication. The fixture now joins
the actual initial snapshot validation before mutation, retaining the production
identity and selection checks. Both ordinary and LI race runs pass thirty
repetitions. No production policy was relaxed.

Final `make test`, `make build-matrix` and `make verify-no-li` pass using the
existing unrelated-schema overlay. Supported ordinary and LI partitions compile
and vet; CUDA link builds remain untested without the CUDA toolchain. No
dependencies or manual content changed, and the unrelated event-schema drafts
remain untouched. The complete provenance, reliable file-output, recovery and
qualification rows remain open; native file isolation alone does not finish
them. Checklist accounting remains 213 checked and 116 open.

Native hunter VoIP now uses physical file keys for TCP assembly, sticky SIP
selection, call lifetimes, SDP endpoint ownership, pending analyses and media
proofs. Callback, expiry and eviction paths remove the exact private owner while
public SIP metadata and diagnostic Call-IDs retain their original text. UDP and
reconstructed TCP share the same file context. Tracker, buffer, endpoint and
cached-analysis namespace text uses the existing shared retention owners; native
TCP connection and queued-page namespace backing is also charged before retention.
No per-file tracker, worker pool or independent allowance is introduced.

Application-filter protocol detection now separates native file flow caches and
SIP promotion pairs under the existing single detector's limits and replay clock.
Private lookup identities preserve physical argument, section, interface and
packet-layer scope while public tuple FlowIDs stay unchanged. Cache state from
TLS in one file cannot suppress SIP identity selection in another file. Fresh
pass reset clears detection state without reviving selection or authorization.
Live and unavailable legacy scope retain their existing behavior.

### POP3 hunter packet-mode compatibility decision

POP3 support requires the same bounded original-packet ownership and current
selection checks as SMTP before its mode can be accepted. Its plaintext default
is port `110`, with explicit custom plaintext ports allowed and implicit
TLS port `995` refused. The existing default SMTP mode and ports `25,587` stay
unchanged; explicit POP3 settings were previously unsupported. Strict selected
CLI, canonical environment and YAML validation must precede runtime effects.

Completed `RETR` and `TOP` messages can supply address and subject fields;
incomplete, refused or encrypted content cannot satisfy those predicates.
Successful `STLS` ends plaintext interpretation in both directions. Body preview
remains opt-in and bounded. POP3 support initially applies to best-effort and
reliable packet forwarding. Event mode remains explicitly refused until it has
an implemented event contract; this change does not extend or reinterpret the
SMTP event schema. IMAP and `all` remain explicitly unsupported hunter modes.

POP3 packet mode is implemented through the shared mail original-ownership graph,
selection proofs, aggregate session/byte limits and capture-owned clock. A native
controller associates commands and replies in capture order, retains `RETR`/`TOP`
contributors through multiline completion, and keeps AUTH challenge responses
inside their command without retaining credential text. Successful `STLS` makes
both directions opaque, including bytes following the reply in the same packet.
Completed folded headers provide deterministic sender, recipient and subject
fields; malformed authoritative sender headers cannot preserve an earlier
fallback. Preview capture remains opt-in, bounded and reset per retrieval.

Actual hunter tests cover grouped originals, removal/re-addition of selectors,
AUTH and STLS, malformed-header order, `TOP 0`, every To/Cc/Bcc recipient, bounded
native state and terminal backing release. Reliable mTLS custody tests cover
completed and incomplete input, corrupt-source accepted-prefix delivery and two
passes with distinct native owners and complete reservation release. New command
contracts validate strict port/configuration precedence and refuse POP3 events
before the debug listener. Ordinary and LI race selections pass three runs;
the complete ordinary email race suite passes, as do complete ordinary and LI
command, hunter, detector and VoIP race suites. The command-owner VoIP regression passes both UDP and TCP
with reused Call-IDs/endpoints across physical file identities.

The matching manual content is updated in English, German and Catalan. Network
file-provenance negotiation, durable parser/output recovery, IMAP and combined
mail modes remain separate open work. Checklist accounting is now 214 checked
and 116 open after separating the implemented SMTP/POP3 packet modes from the
remaining IMAP/`all` requirement.

Final `make test`, `make build-matrix`, `make verify-no-li`, `make manual-check`
and `make manual` pass against the integrated worktree. The existing overlay
preserves the unrelated event-schema drafts; those files remain untouched.
Supported ordinary and LI partitions compile and vet. CUDA link checks remain
unavailable without the CUDA toolchain. All three manual editions build and
preserve their shared code, links and heading contracts; the installed Gettext
helper reports its existing mdBook version mismatch warning. No dependencies,
wire signatures or durable-store formats change in this increment.

### IMAP and combined hunter packet-mode compatibility decision

The default protocol remains SMTP on `25,587`. POP3 retains plaintext port
`110`; IMAP adds plaintext port `143`, with explicit custom plaintext ports
allowed. Implicit TLS ports `465`, `993` and `995` remain refused. Combined
`all` mode routes disjoint configured server ports through one mail processor,
original-ownership graph, reassembler and aggregate session/byte allowance.
Ambiguous port assignments fail preflight rather than guessing a protocol.

IMAP and combined modes support packet forwarding only; event mode remains
explicitly refused without an implemented event contract. Message selectors use
complete, unambiguous captured FETCH or APPEND literals after matching tagged
`OK`; negative, incomplete and ambiguous replies cannot supply those fields.
Command and mailbox predicates require captured state, and successful STARTTLS
ends plaintext interpretation. No authorization, expiry, durable-store or event
schema contract changes are authorized by enabling these modes.

### Native live physical-state isolation

Native IPv4 and IPv6 capture now key fragment retention by supplied physical
source and a checked encapsulation prefix ending at the fragmented IP header.
An inner VXLAN header visible only in the first outer fragment cannot split its
siblings. Actual interface names supply missing physical interface facts;
producer, session, epoch and index identities are never fabricated. Unavailable
required encapsulation is refused before admission. IPv6 namespaces share the
existing datagram map, clock and aggregate pool rather than creating owners per
scope. Matching contexts complete normally and terminal cleanup releases the
same shared reservations.

Native hunter and tap TCP assembly also preserve physical source identity and
the independently checked full analysis-packet prefix. Supplied known-empty
encapsulation cannot hide an actual VLAN or owned tunnel. Physical interface
separation remains effective when interfaces share a logical observation domain.
Supplied original IP version and known-zero interface indices remain intact;
private derivation does not mutate source stamps. Existing file namespace bytes
and genuinely unavailable legacy identity retain their compatibility behavior.
Logical call/media domain policy remains separate from byte-stream identity.

Application-filter detection uses the same physical separation within its one
detector's existing flow, cache and SIP-pair allowances. Private cache keys do
not alter public tuple FlowIDs or introduce per-source budgets. This advances
the common-scope requirement; complete propagation through every correlation
and output boundary remains open.

### Native mail completion and qualification

IMAP and combined `all` packet modes now use the one native mail processor and
its bounded ownership graph, workers, capture clock and selection reservations.
FETCH extraction requires one positive 32-bit message number, or a UID whose
exact value is captured before the response literal. Supported standalone
full-message/header sections must match the request; sets, ranges, partial
sections, unsolicited data, competing commands and extra attributes cannot
supply message fields. Literal lengths are checked before retention, and
matching closing syntax and tagged `OK` precede publication. APPEND requires its
captured continuation when synchronizing. Early rejection retires parser
ownership safely while discarding an already-started literal tail. Successful
STARTTLS makes both directions opaque at the captured boundary.

Captured SELECT/EXAMINE and supported APPEND mailbox arguments supply local
mailbox predicates; pending, failed or ambiguous selection clears old context.
The local command predicate applies only to completed IMAP FETCH/APPEND, even
in combined mode. Missing fields cannot match wildcard predicates. Protocol
labels belong to each native generation rather than a shared handler, including
independent packet selection without message fields.

SMTP and POP3 transparency now remove the first dot from every nonterminating
dot-leading line while preserving original bytes. SMTP event reconstruction
recognizes the original terminator before unstuffing, so a literal dot line
cannot prematurely complete DATA. Actual producer tests retain whole shared
originals and common-only selection evidence. Existing native SMTP transaction,
reset, STARTTLS, shared-original and policy-revalidation coverage justifies
checking off those two previously open parent tasks; broader signed delivery,
resource and event-path qualification remains open.

IMAP tests exercise captured completion, negative and premature replies,
continuations, quoted/invalid mailbox arguments, exact sequence/UID attribution,
selector removal/re-addition, shared session/worker limits, checked literal
overflow and terminal release. Reliable file tests cover EOF, incomplete input,
corrupt-input accepted prefixes and separate owners across two passes. Combined
mode tests run completed SMTP, POP3 and IMAP messages through the same processor.
The matching operator content is translated into German and Catalan and checked
in every rendered manual edition. Checklist accounting is now 217 checked and
113 open; the remaining common-scope and full packet/event qualification rows
remain open.

Final integrated ordinary and LI race suites pass for capture, detector, native
mail, hunter, event analysis, processor and hunter/tap commands. Required
`make test`, `make build-matrix` and `make verify-no-li` pass with the existing
unrelated-schema overlay selected explicitly through the make command line.
All supported ordinary and LI partitions compile and vet; CUDA link checks are
skipped because the CUDA toolchain is unavailable. `make manual-check manual`
passes, and rendered review covers all affected chapters in English, German
and Catalan. No dependencies, public event schemas, signed-wire contracts or
durable-store formats change in this increment.

### Live native correlation and retained-reader compatibility decision

Native live call, media and SMS lookup will preserve supplied capture activation,
producer/session and encapsulation facts. An explicitly configured logical
observation domain continues to share mirrored interfaces by projecting away
only physical interface name/index. Logical SIP/media/SMS ownership also
excludes the original packet IP version so captured SDP can associate explicitly
negotiated media from another IP family; endpoint validation remains
family-specific, and physical byte-stream/detector namespaces retain IP facts.
Producer/session/epoch and the independently checked ordered encapsulation prefix
remain part of logical ownership. Existing file correlation and file SMS
projection remain unchanged. Local typed prefix carriers preserve checked facts
through synthesized TCP SIP without changing immutable source stamps, public
Call-IDs, signed media inputs or wire/storage contracts. Existing shared
registries and reservations remain the owners; this does not create allowances
per interface, tunnel or packet.

Native reader queue payload, sequence-range backing and queue descriptors will
use the existing mail session/content/aggregate reservation owner before retained
allocation. Charges survive both parser checkpoints and a blocked pipe write
until the final reference is released. Queue overflow, quota refusal and
integrity failure fence interpretation rather than joining bytes across loss.
These are logical retained-storage charges, not a Go heap/RSS acceptance gate;
configured limits and defaults remain unchanged.

### Retained native input and DNS selection evidence

Native SMTP reader payload copies, fixed queue descriptors and retained TCP
sequence-array backing now reserve the existing mail content/session/aggregate
budget before allocation. Array replacement reserves old and new storage during
copying. Shared chunks keep their complete backing charge while either a parser
range or queued/blocked pipe write owns it. Checkpoints and integrity fences
cannot release a blocked writer's storage early; close joins the pump before
final reservation retirement. Reader-local byte/queue refusal now reports its
owning mail session once, including first/reverse reader admission, instead of
letting workers exit with a live unreported session. Ordinary worker-limit
refusal keeps its established directional behavior.

Actual native tests separate reader-queue exhaustion from preview exhaustion.
The long STARTTLS binary-drain fixture explicitly configures queue headroom for
its burst while retaining the original SMTP line bound. No product default or
performance gate changes. Focused ordinary/LI races cover fixed admission,
shared quota refusal without sibling eviction, range replacement, blocked pump
ownership, normal EOF and concurrent close; the complete capture and mail race
suites also pass.

Native POP3 and IMAP now retain charged byte/sequence evidence for pending
semantic metadata independently of early raw packet publication. Command, tag,
mailbox, header and preview dependencies retain the exact still-live intervals
while sharing indivisible allocation backing. Retiring one coalesced owner does
not preserve a comparison history for its released prefix. Identical retained
retransmissions remain nonduplicating; conflicting evidence fences later
semantic admission without revoking independent packet authority. A successful
producer admission remains the semantic handoff boundary, rather than extending
parser history through transport queues. TCP serial distance at or beyond the
inherent half-space bound is refused before interpretation. Actual producer
races cover early IP publication, tag/mailbox dependency changes, sequence wrap,
coalesced owner retirement, resource refusal and final release.

DNS-positive packet selection now validates the complete message before visiting
questions, answer owners and CNAMEs. UDP declared lengths must cover the complete
immediate IP/extension payload; link padding stays outside that test. TCP needs
one exact length-prefixed frame. Malformed, truncated, fragmented, partial and
coalesced inputs cannot borrow a decoded prefix's domain authority. Split or
coalesced TCP packet forwarding still needs a native contributor/selection owner
and remains open. Existing native DNS trackers independently retain checked
VLAN/tunnel prefix identity within their one configured byte ledger, including
namespace scratch and expiry before admission. Supplied known-empty scope
cannot hide an actual prefix. Distinct directed outer tunnel transports remain
distinct; these tests do not establish an inferred bidirectional tunnel policy.

The observation-identity definition is verified complete by immutable Scope,
canonical presence-aware LocalKey and ordered VLAN/VXLAN/ESP tests. Its separate
all-path propagation row remains open. Unsupported HTTPS/mail profile rejection
and default INFO operational diagnostics are also verified by actual command
preflight and redaction tests. Deliberate protocol output, DEBUG content and
selected nonsecret configuration display are outside that default-diagnostic
claim. Checklist accounting is now 219 checked and 111 open.


Native live SIP call selection, SDP/media endpoints and multipart SMS now use
private local namespaces containing supplied producer/session/epoch and the
independently checked physical prefix. Explicit mirror domains share interfaces
within the same activation; unscoped input cannot borrow that ownership. Native
tap enables the same policy for TCP reconstruction, its call registry and
central output/cleanup. Raw public Call-IDs and signed media identities remain
unchanged. Synthesized TCP SIP retains the original checked prefix through
packet-only filtering and accounts for its retained text. Existing shared
registries, lifetime tokens and resource owners continue to enforce their limits.

Actual producer regressions cover sticky UDP selection, scoped RTP endpoints,
VLAN separation, explicit mirror controls, unscoped rejection, multipart SMS,
IPv4 SIP with IPv6 SDP-negotiated media, TCP injection, shared endpoint custody,
and central cleanup. The legacy sticky-dialog fixture now supplies independent
mirror provenance throughout rather than mixing scoped and unscoped packets.
The DNS runtime preflight fixture separately supplies its checked ingress prefix
and still asserts zero caller lazy-decoder invocations before and after runtime
refusal. Independent review found no additional reader-retention or native
call/media integration defect.

Final integrated ordinary and LI race suites pass across capture, DNS, native
mail, hunter, pipeline adapters, SMS, processor, VoIP and hunter/tap commands;
event analysis also passes both complete race suites. LI qualification includes
existing repeated native tap capture, isolated media, read-only logical replay,
expiry, revocation and delivery settlement. This support already exists in
commit `744cfc46`; the separate imported prepared-capture LI guard remains intact.
`make test`, `make build-matrix` and `make verify-no-li` pass with the protected
schema overlay explicitly selected. CUDA link checks remain skipped because
there is no configured CUDA toolchain. `make manual-check manual` passes with
German and Catalan translations and rendered review. No dependencies, public
event schemas, signed-wire contracts or durable-store formats change.


### Native DNS packet reconstruction compatibility decision

Dedicated `hunt dns` packet forwarding now installs the existing native DNS
framer before positive domain selection. This extends the existing exact-frame
packet behavior to split and coalesced TCP frames without manufacturing captured
packets. An indivisible original spanning multiple messages needs surviving
selection for every owner; independent captured IP or empty-policy permission
remains original-local. Flat inherited IDs authorize every owner, while local
grouped evidence retains alternative predicates. Captured predicate lifetimes
remain subject to acceptance and seal checks; adding a filter cannot select
historical message bytes. Generic `hunt` packet-local matching is unchanged.

The existing `hunter.dns.buffer_bytes` and `hunter.dns.max_sessions` settings are
applicable in dedicated packet mode as well as event mode, retaining their
64 MiB and 100000-session defaults. Packet mode uses one logical allowance for
retained raw/source descriptors, predicate evidence, native framing/pages and
query correlation across all capture sources; these are neither heap/RSS claims
nor performance targets. No wire, signed artifact or durable-store format
changes. Unsupported older behavior is not reinterpreted as recorded authority.

TCP domain selection requires an observed SYN to establish the native framing
generation. Midstream input without that proof can qualify only through its
independent captured IP or empty-policy permission. Replay passes receive fresh
owners and never use wall-clock ticks to advance retained-state expiry.

### Native DNS packet reconstruction implementation and qualification

Dedicated packet mode now uses the shared native assembler and DNS framer before
domain selection. Immutable contributor snapshots intersect across a completed
message. Coalesced originals require every message owner's surviving permission;
their flat inherited IDs contain only common predicates. Independent packet
permission remains local to its original. Producer admission and seal revalidate
captured lifetimes. Equivalent ordinary policy publication preserves incomplete
messages, while predicate withdrawal/re-addition and strict capture-generation
changes cannot authorize older bytes. Generic packet-local DNS behavior remains
unchanged.

An ordered publication frontier preserves original capture order across flows
and directions. Early independent publication releases raw output custody while
pending semantic owners retain their conflict evidence. Exact pending
retransmissions can share surviving owners; released history supplies no domain
authority. Half-space ambiguity, malformed framing and unresolved owners stop
the affected reconstruction without manufacturing packets. Physical timestamp
knownness remains separate from retention time; split frames require timestamp
proof from every contributor before query/response RTT is available.

One configured byte ledger covers original bytes and provenance, selection
snapshots/proofs, framing pages and ranges, decoding workspaces, graph edges and
query correlation. Existing query byte/count subset limits remain enforced
inside that total. Live expiry uses the owned monotonic clock; replay advances
from observations and applies its final watermark after accepted frames drain.
Cancelled finish establishes an immediate ingress fence, and final close still
joins the native owner before producer storage retires. Tests verify final zero
claims, shared-limit refusal without sibling eviction, exact expiry boundaries,
counter saturation and policy refusal without false raw-packet loss.

Completed logical DNS messages retain the configured tunneling analysis, once
per message, and exact-frame originals retain typed scalar metadata. Split and
coalesced originals remain flow-only. Successful raw-original admissions update
matched-packet counters once per original. Actual source-worker and reliable
spool tests exercise framing, FIFO ordering, metadata preservation, policy
publication, revocation, cancellation and EOF rather than only provider mocks.

Related ownership checks also close a queued SIP reader barrier reservation on
conflict while keeping drain joined behind an admitted blocked callback. Native
SSH pending banner state now rejects inherent TCP serial half-space ambiguity
before interpretation and releases the affected reservations. Focused ordinary
and LI races cover both changes.

The HTTPS alternative is verified through explicit rejection: both nonempty
keylog file and pipe modes fail before debug, file, transport or capture setup.
Command tests cover flag/environment/YAML precedence, explicit empty overrides,
redacted errors and unchanged global configuration. This closes the existing
"otherwise reject" branch; HTTPS decryption and reliable key side-product
delivery are not advertised or implemented by this increment.

`make test`, `make build-matrix` and `make verify-no-li` pass with an overlay
excluding the unrelated local schema drafts. The affected DNS, capture, event
analysis, hunter, VoIP, processor and hunter/tap command LI race suites pass;
native DNS core and actual source-worker tests also pass three runs in ordinary
and LI race builds. The final complete ordinary hunter and hunter-command race
suites pass as well. `make manual-check manual` passes with all 6444 messages
translated in both German and Catalan, and the changed caveats reviewed in all
three rendered editions. CUDA link builds remain skipped without a configured
CUDA toolchain. No dependencies, public schemas, wire contracts, durable-store
formats or performance gates change. Checklist accounting is now 221 checked
and 110 open; the broader common-pipeline and all-path tasks remain open.

### Shared TLS framing and packet-local authority compatibility decision

The existing event-analysis TLS record/handshake framer will move into a shared
TLS component. It will retain the same supplied byte limit and caller-owned
reservation interface, with no new numeric defaults. Event analysis keeps its
native TCP assembly, combined directional envelope, parser-workspace and
projection ownership. The shared framer exposes both handshake payload ranges
and every contributing record-header range; a header shared with an incomplete
successor cannot retire when only the first coalesced hello completes.
Record version and provenance are retained per contributing record within that
same byte allowance. Retiring a completed hello recomputes the successor's
context from its surviving records, rather than inheriting the earlier hello's
source or record version. These descriptor/context claims can cause an honest
earlier resource refusal; they do not increase the configured allowance.

Packet-local positive TLS authority will require one complete validated hello
occupying the entire immediate TCP payload. Metadata parsing and detector hints
may continue recognizing a prefix; they do not grant packet selection. Generic
or dedicated fallback packets containing partial, extra or opaque payload must
qualify through independent direct evidence until the native TLS contributor
owner is installed. This prevents an earlier hello from selecting later
unexamined bytes. It does not claim that split/coalesced packet selection is
complete. The native owner will consume the same shared framer through the
existing capture-pass integration, preserving original custody and policy
lifetimes without introducing a second hunter packet loop. Public wire,
storage, signing, dependencies and performance gates remain unchanged.

Dedicated `hunt tls --forward-mode events` will admit capture-eligible bytes to
the existing bounded event runtime before TLS field selection. A mutually
exclusive completed-TLS profile will honor the command's configured ports and
select only validated native hellos. Existing event reassembly byte/session
limits and clock/expiry ownership remain unchanged. Physical epoch fencing and
serialized event-policy replacement continue to discard pending earlier-policy
state, so a new predicate cannot select an older prefix. The profile's ports,
local capture BPF and no-filter behavior enter a versioned analysis fingerprint;
older generic retained event directories cannot silently acquire this profile.
This changes neither the event schema nor custody format, and does not enable
split packet forwarding before its separate native contributor owner exists.

### Shared TLS framing and completed-event selection implementation

The shared `tls.StreamFramer` now owns record-to-handshake assembly for the
existing event runtime. Event analysis retains TCP assembly and its combined
directional envelope, and adapts its existing reservation categories to the
shared component. There is no parallel event-only handshake assembler. Record
headers and handshake payload have distinct original TCP range dependencies;
headers shared by completed and incomplete owners remain available for conflict
comparison. Replacement arrays are precharged while prior backing remains
owned, and callback refusal preserves pending evidence until final release.

Per-record provenance and record version now follow the surviving dependencies.
A hello spanning records one and two cannot lend record one's source, partial
flag or version to a successor starting in record two. Retired context
references are cleared before their text reservation is released; live descriptor
backing remains charged. Focused tests cover shared headers, retained overlap,
replacement refusal, callback refusal, context refusal and final zero usage.
Pending hellos cannot bridge application-data, alert or heartbeat records; prior
completed output and independent reverse-direction interpretation survive that
directional stop. Existing compatibility CCS handling is preserved. See
[RFC 8446 section 5.1](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.1)
for fragmented-handshake record boundaries.

Dedicated hunter TLS event mode now sends capture-eligible segments to that
bounded runtime before SNI/JA3/JA3S/JA4 selection. A native-only completion marker
distinguishes validated hello interpretation from transported metadata and
detector hints. The owned TLS port list takes precedence over generic HTTP/SSH
port conventions, and each coalesced hello has its own selection decision.
Non-TCP input and other application metadata cannot acquire TLS-profile output
rights. Independent connection accounting remains available. The existing
shared reassembly limits and connection expiry still apply, with refusal
reported as analysis loss rather than fabricated packet loss.

The concrete capability catalog contains BPF, IP and TLS field families without
claiming RADIUS ingress. Explicit event-to-packet fallback fails before runtime
setup. Current capture permission and field/IP/no-filter selection are checked
at completed-message admission. Actual policy publication resets pending
interpretation and the event producer: removing and re-adding an unchanged rule
ID cannot complete an earlier prefix, while a full fresh-generation hello still
selects. The versioned TLS analysis fingerprint prevents retained generic-profile
events from being relabeled; recovery refusal leaves the original bytes and
stored policy unchanged.

Generic and dedicated packet-local TLS matching now requires exactly one complete
validated hello occupying the immediate TCP payload. Tests reject a matching
hello followed by a second hello/record, an incomplete record or an opaque tail,
as well as truncated and fragmented originals. Independent direct IP selection
survives without attaching unavailable TLS IDs. Metadata and detector prefix
recognition retain their existing separate behavior. This is a packet-local
authority correction; the native split/coalesced packet contributor task remains
open.

Runtime qualification covers every TCP split and TLS-record boundary, coalesced
hello gates, configured nondefault ports, forged metadata, lazy caller decoders
and unrelated datagram protocols. The actual hunter capture-buffer, native
analysis, event custody and mTLS processor path delivers only the selected split
and coalesced hellos with source provenance and valid delivery identity, without
substituting raw packet output. ECH outer-name visibility and HRR's own JA3S
remain intact; HRR output does not mark an event as established.

Final ordinary and LI race suites pass for hunter/commands, TLS, event analysis,
processor packages, pipeline adapters and tap/sniff/watch. Shared-framer and
completed-profile boundary tests also pass repeated focused race runs. The
reviewed TLS command help snapshot is updated. `make test`, `make build-matrix`
and `make verify-no-li` pass against committed schema definitions through the
temporary overlay, leaving unrelated local drafts untouched. CUDA link checks
remain explicitly skipped without a configured toolchain. `make manual-check`
and `make manual` pass for English, Catalan and German, with all 6448 current
messages translated in both catalogs and rendered review of the changed text.
No dependency, public schema, durable-store or signing revision changes.
Checklist accounting is now 224 checked and 111 open after adding explicit TLS
subtasks; native TLS original-contributor packet integration and the broader
common-pipeline rows remain open.

### Native TLS original-contributor compatibility decision

Dedicated `hunt tls` packet mode now installs a capture-owned native processor
through the existing capture-pass factory. It uses the same shared TLS
record/handshake framer as event mode, preserving exact originals instead of
manufacturing captured packets. Message dependencies include every contributing
record header as well as handshake payload. Original byte coverage is a union;
selection remains the conjunction of all completed and pending message owners,
including headers shared with an incomplete successor. Captured IP/no-filter
permission remains original-local and final producer admission/seal revalidates
surviving captured predicate lifetimes.

This mode uses the existing `events.reassembly.max_retained_bytes` allowance
for one shared total across originals/provenance, immutable selection evidence,
native pages, framing, decoding and graph ownership. Existing native event
connection-count, idle-expiry and combined-application bounds supply the
remaining limits; no new numeric defaults or performance gates are introduced.
These logical claims are not heap/RSS estimates. A physical source/pass and
strict capture-policy generation own reconstruction. Equivalent ordinary policy
publication may preserve already captured lifetimes, but newly enabled or
re-added predicates cannot select older bytes. A SYN establishes the native TCP
generation; midstream input can qualify only through independent original-local
permission. Replay receives fresh owners and its capture high-water clock;
transport replacement does not reset an active capture owner.

FIFO publication spans flows and directions. Raw producer custody and pending
semantic conflict evidence have separate references; releasing one cannot erase
another pending owner. Released history supplies no renewed selection authority.
Unresolved, opaque, invalid or refused contributors cannot borrow an earlier
hello's fields. Split/coalesced originals carry flow metadata; exact single-hello
originals may retain their validated typed metadata. Generic `hunt` retains its
exact packet-local shortcut. Public schemas, signed authority, stored custody
formats and dependency versions remain unchanged.


Native TLS contributor verification

The processor retains separate original byte-coverage and pending-message
references, including shared TLS record headers. Early independently selected
originals keep conflict evidence until dependent interpretation settles. Complete
unsupported handshake messages are intentional nonmatches; opaque interruptions
cannot bridge an unfinished hello. Unknown or contradictory physical provenance
cannot establish a native interpretation. Budget refusal fences the exact source,
ordered encapsulation and capture-policy generation without fencing a same-tuple
sibling. An ingress-owned namespace workspace, derived from existing source
representability bounds, remains charged inside the configured total even under
pressure. Startup rejects totals below the descriptor/native minimum; this is
neither a new default nor a heap/RSS requirement. Both directional record buffers
and pending handshakes share the existing combined application envelope.

Actual source-worker tests cover every record split, coalesced owners, shared
headers with an unfinished successor, original order across reverse completion,
opaque interruptions, conflicting retransmissions, ECH outer-name selection,
predicate revocation/re-addition and final producer validation. Reliable mTLS
custody tests preserve exact original bytes and provenance across equivalent
policy publication while refusing revival of older bytes by a re-added rule.
Split/coalesced originals remain flow-only; no packet or transport proof is
manufactured. Generic packet-local matching and local tap packet integration
retain their documented scope; broader common-pipeline tasks remain open.

Full TLS package race suites pass three repetitions in ordinary and LI builds
(3.535 s / 3.476 s). Final command/source/producer integration races pass three
repetitions (hunter 3.345 s / 4.559 s); affected event runtime, metadata projection
and command race suites also pass. Processor-only test compilation is checked.
Manual validation and all three editions build, with all 6,451 messages translated
in German and Catalan and rendered review of the affected hunt/TLS pages.

The required full ordinary test run reports one existing mail QUIT fixture
failure: `TestMailNativeQUITDrainsBinaryTailBeyondLineBudgetBeforeFIN` times out
waiting for independently selected binary tail input before FIN. Its burst is
1,088,000 bytes against the fixture's default 1 MiB shared content allowance;
queued reader ownership can exceed that allowance depending on scheduling. The
failed run does not report buffer statistics, so quota refusal is a concrete
possible cause, not a confirmed diagnosis of that run. Isolated committed-HEAD
and current-tree checks each pass three repetitions. Approval is pending for a
test-only explicit 4 MiB allowance matching the existing STARTTLS burst fixture;
production limits and the original line-budget assertion remain unchanged.
The dedicated LI test partition, `make build-matrix` and `make verify-no-li`
pass; CUDA link checks remain skipped without a configured toolchain. Unrelated
local event-schema drafts remain untouched and excluded from qualification through a temporary HEAD
overlay. No dependency, public schema, durable-store or signing revision changes.
Checklist accounting is now 225 checked and 110 open.

### Native TLS tap integration and compatibility decision

The unchanged committed hunter package and the complete required `make test`
target now pass on recheck. The temporary qualification overlay adds buffer
statistics only to the existing mail fixture's failure message and supplies
committed definitions for unrelated local schema drafts. Neither fixture limits
nor runtime behavior changed. The earlier mail failure remains recorded above;
approval for changing that unrelated fixture remains pending.

Dedicated `tap tls` previously accepted local SNI selectors without installing
them in its output path and parsed the flag backing variable for ports. Native
integration now shares the existing TLS framer and original-contributor owner
with hunter, using one
immutable typed command configuration and the existing per-pass tap lifecycle.
Local SNI alternatives form one mandatory selector family, conjunctive with
management selection. Neither management IP matches nor no-filter admission may
bypass a configured local SNI restriction. Selection of an indivisible original
requires every completed message owner to satisfy that local family.

The local source publishes retained originals through its existing batch and
consumer boundaries, with ordinary grouped lifetime proofs and final guards.
It does not manufacture signed capture authority or route completed TLS evidence
back through packet-local field matching. Finite EOF settles the native owner
before closing batches, and replay rearms a fresh owner using the existing pass
coordinator. Existing shared byte, session, idle and application bounds apply;
no wire/storage revision, dependency or new numeric default is planned.

- [x] Resolve tap TLS ports and local SNI/file settings as immutable typed values with flag/environment/YAML precedence, validating before runtime side effects.
- [x] Share native TLS captured-predicate selection with a local publisher, preserving the independent conjunctive local SNI family and ordinary grouped proofs.
- [x] Integrate a bounded native TLS original owner with tap source publication, replay progress, EOF and joined shutdown through the existing pass lifecycle.
- [x] Verify actual tap TLS output for split/coalesced originals, configured ports, local and management restrictions, revocation, bounded refusal and repeated capture; update operator documentation and translations.


Native TLS tap verification

The tap-visible provider shares captured predicate snapshots, grouped proofs and
allocation preflight with the hunter. Thin hunter publication adapters preserve
its existing statistics and reliable custody behavior. An immutable command SNI
filter is a separate conjunct: no direct IP or unfiltered management permission
can bypass it, and a missing, opaque or unfinished owner supplies no local match.
Purely local selection supplies no invented management ID or signed authority.
The source rejects native installation alongside independently configured VoIP,
learned, RADIUS or conflicting TCP/capture-policy selectors rather than silently
bypassing their admission.

Source publication serializes borrowed typed metadata into independently owned
queue metadata before returning. Original/proof leases survive batching and
consumer admission, then retire exactly once even on abandonment, payload quota
refusal, guard rejection or cancellation. Reentrant release callbacks execute
after publication and policy locks are released. One existing source worker
preserves global original order. Each finite pass advances ordered observation
progress, applies the final source high-water and joins native EOF before
settlement/rearm. Pre-start stop and startup failures also retire installed
owners. The shared TLS owner now applies its recorded final replay observation
before flushing, covering hunter EOF as well as local tap.

Thirteen actual tap source-to-processor-to-PCAP cases pass three race repetitions
in ordinary and LI builds (1.762 s / 5.668 s). They cover nondefault ports, local
SNI under allow/deny and remote IP/SNI rules, split/coalesced/incomplete originals,
exact bytes and physical timestamps, two passes, rule withdrawal and
remove/re-add after real prefix capture, and a configured forwarding allowance
refusal after native admission. Native and source quotas return to zero. Source
unit tests cover every publication guard boundary, metadata borrowing, drop and
abandoned-queue cleanup, reentrant release and forbidden independent selector
composition. Source/pipeline race suites pass; focused source races pass three
repetitions in both ordinary and LI builds (1.073 s / 1.081 s).

Shared provider and existing HTTP/hunter selection races pass three repetitions
in ordinary and LI builds (1.659 s / 1.628 s), with standalone tap partition
checks too. Full affected command and TLS race suites pass for both builds
(tap 5.290 s / 6.454 s; hunt 5.563 s / 5.612 s; TLS 1.889 s / 1.873 s).
Typed configuration tests verify all three settings' selected sources, explicit
empties, native scalar types, shared capture/framing ports and limits, file
snapshot stability and validation before debug setup or selector I/O. The full
required `make test`, `make build-matrix` and `make verify-no-li` pass. The earlier
mail fixture remains unchanged and does not fail these qualification runs.
CUDA linking remains skipped without a configured toolchain.

Manual checks and every edition build pass with all 6,455 current messages
translated in German and Catalan; nine rendered hunt/tap/TLS pages are reviewed.
Unrelated event-schema drafts remain untouched and are excluded using the same
temporary qualification overlay. No dependency, signed-authority, public schema
or durable-store format changes. Dedicated TLS tap parity is verified; the
broader common-pipeline and tap parity rows remain open for other protocols and
shared paths. Checklist accounting is now 229 checked and 110 open.

### Native DNS tap integration and compatibility decision

Dedicated `tap dns` shares the native DNS packet owner and its exact-original
publication path with hunter. This replaces packet-local domain matching and
legacy source parsing with completed-message selection/enrichment. Local domain
patterns form an independent OR family, conjunctive with management selection;
IP or empty-policy admission cannot bypass that family. Only validated wire
question names, answer owner names and CNAME targets can satisfy it; correlation
metadata supplies no new positive domain authority. Coalesced originals require
all completed owners, preserving captured predicate lifetimes and final guards.

Ports, UDP-only, domain/file settings and legacy tunneling enablement use
strict selected-source resolution and one pre-runtime snapshot. The existing
shared reassembly byte allowance and connection-count bound provide native
limits; query correlation retains its established normalized bounds and expiry.
No dependency, public wire, signed authority or retained-store revision changes.
Explicit canonical analysis ports must agree with dedicated capture ports;
explicit canonical notice enablement retains precedence over the legacy toggle.
Canonical notices remain processor-owned and are not synthesized by source
metadata enrichment. Each pass owns its analyzer and native state on one
observation timeline, with EOF join before analyzer retirement and fresh replay
state through the existing tap pass coordinator.

The DNS owner also enforces the existing physical-source, ordered-prefix,
generation and resource-refusal isolation requirements. Source-key workspace is
charged before allocation within the supplied native allowance; exact refusal
fencing preserves sibling scopes and capture-policy generations. This introduces
no numeric default or performance
gate. Missing UDP source identity disables correlation but does not invent or
erase direct evidence from a complete validated datagram.

- [x] Resolve tap DNS ports, UDP-only, domain/file and tunneling settings immutably with typed source precedence; keep canonical analysis ports/notices consistent before runtime side effects.
- [x] Share native DNS selection and completed-message enrichment with tap, requiring every owner to satisfy any configured local domain family and revalidating ordinary management lifetimes.
- [x] Integrate DNS tap native EOF/replay/analyzer ownership and verify exact source/prefix/generation fencing with precharged namespace workspace.
- [x] Verify actual DNS tap output and canonical notices through UDP, split/coalesced TCP, nondefault ports, UDP-only, policy replacement, quota refusal and repeated capture; update documentation and translations.

Native DNS tap verification

The shared selection provider retains exact captured predicate lifetimes and an
immutable local-domain owner. Validated completed messages enrich metadata once
before selection; wire questions, answer owners and CNAME targets supply local
matches, while correlation supplies none. Local constraints remain mandatory
under direct IP and explicit no-filter management alternatives. Grouped owner
proofs and ordinary final guards preserve revocation and remove/re-add behavior
without inventing signed authority. Hunter adapters preserve their existing
statistics and forwarding behavior.

Physical source stamps, explicit interface/file names and independently decoded
encapsulation must agree before semantic interpretation. Missing source names
are normalized without merging distinct sources. Namespace scratch is reserved
before allocation, including when all dynamic capacity is occupied. Pressure
fencing includes capture-policy generation; a refused stream cannot terminate a
sibling generation. Resolved predecessors release graph reservations before a
successor's independent selection probe. The final replay high-water expires
state before EOF can flush queued frames. Dedicated tests exercise contradictory
contexts, unknown-source UDP direct evidence, exact generation isolation under
full capacity and expiry of a queued frame before final flush.

The shared native source publisher now returns pre-collector quota errors rather
than reporting successful admission. The native owner records the corresponding
loss once; the legacy source path keeps its own accounting. A later queued guard
refusal remains a separate stage and does not undo prior collector admission.
Actual DNS and TLS tap quota regressions verify zero forwarded originals, two
lost originals, exactly two aggregate source drops and complete reservation
release in both ordinary and LI builds. Source unit tests cover full/oversized
payloads, finite failure/cancellation, reentrant release and later inline guard
refusal.

Nineteen actual DNS tap scenarios pass three race repetitions in ordinary and LI
builds, including exact UDP and split/coalesced TCP output, nondefault ports,
UDP-only mode, conjunctive local/management restrictions, policy withdrawal,
two-pass replay, quota refusal and canonical-notice enablement/precedence.
Canonical analysis emits one completed-message notice when enabled and none
when explicitly disabled, including with legacy enrichment enabled. Typed
configuration tests cover selected flag/environment/YAML values, explicit
false/empty settings, invalid native types, port agreement, one-time file
snapshots and failure before selector I/O or debug startup. Independent review
found no substantive configuration or runtime-lifecycle issue.

Full affected ordinary/LI race suites pass for tap (5.620 s / 7.141 s), hunt
(5.290 s / 5.155 s), DNS (2.856 s / 2.866 s), source (3.187 s / 3.195 s) and
pipeline (1.051 s / 1.061 s). Focused native source admission races pass three
repetitions in both builds; shared provider tests also pass standalone tap and
tap/LI partitions. Manual checks and all edition builds pass with all 6,461
current messages translated in German and Catalan. Six rendered tap/DNS pages
are reviewed, including localized configuration and canonical-notice guidance.

The final sequential `make test`, `make build-matrix` and `make verify-no-li`
pass. An earlier rerun encountered an occupied fixed integration-test port
(`127.0.0.1:50064`); the listener was absent on inspection and the unchanged suite
passed on retry after concurrent qualification finished. CUDA linking remains
unrun without its configured toolchain. Unrelated event-schema drafts remain
untouched and are excluded using the temporary qualification overlay. No
dependency, public schema, signing-input or durable-store format changes.
Dedicated DNS tap parity is verified; the broader common-pipeline and tap parity
rows remain open for other protocols and shared paths. Checklist accounting is
now 233 checked and 110 open.

### Native mail publication ordering repair

The required role/LI build, package-compilation and vet matrix passes. Full
`make test` exposed the existing
`TestNativeAllMailUsesOneProcessorForCompletedSMTPPOP3AndIMAP` ordering defect:
a source sequence of 3 was published after 26. An unchanged HEAD overlay
reproduced the failure twice in twenty repetitions (5 after 14 and 3 after 14),
so it predates the HTTP tap increment. This differs from the previously reported
mail QUIT fixture issue; that fixture remains outside this repair.

The user approved this repair on 2026-11-13. Per-generation publication locking
cannot enforce capture order across independent SMTP, POP3 and IMAP workers.
Native mail needs one shared admission-order frontier and a serialized publisher
driver. The frontier must include independent selection and every terminal
path, without another unbounded output queue. Completed later generations keep
charged originals, selection metadata and publication custody until their
positions resolve; rejected, aborted and EOF-incomplete predecessors release
positions. Current-policy sealing, aggregate resource limits and release
callbacks outside locks remain mandatory. Legacy non-native mail paths retain
their existing behavior.

- [x] Enforce bounded native mail publication order across SMTP, POP3 and IMAP generations, retaining independent proof and charged publication custody until publication or terminal cleanup.
- [x] Verify deterministic cross-flow selection, predecessor rejection/incomplete EOF, withdrawal, quota refusal, active publication and cancellation; pass the existing multiprotocol ordering regression and full required qualification before committing this repair.


Native mail publication verification

The shared native store reserves one intrusive publication ticket per original
before policy callbacks. A single driver publishes the ready capture-order
frontier across SMTP, POP3 and IMAP generations; later completed messages cannot
pass unresolved predecessors. Original, snapshot, graph, projection and ticket
custody remain charged through parked and active publication. External policy,
publication and release callbacks run outside publication/store locks.

Independent original permission is frozen before native framing sees an
admitted record. It can publish without another input or EOF, survives later
semantic failure, and still requires current local and management lifetimes.
Parser and publication owners share the existing raw allocation. Completed
SMTP producer custody survives ordinary owner close; POP3/IMAP retain their
existing final integrity guard. Cancellation, close, refusal and incomplete EOF
release every publication position and reservation. A detached original whose
selection callback is still pending counts once on abort, including late
callback failure; an already active external publisher is not counted again.
Already published independent originals do not become raw loss on parser abort.

Deterministic tests cover all six cross-protocol directions with selected,
unselected and EOF-incomplete predecessors; withdrawal and remove/re-addition;
actual malformed IMAP framing with independent IP evidence and mandatory local
selection; quota refusal; active external publication; cancellation and closed
store cleanup; and abort during blocked selection with late success or error.
Existing scope and generation fixtures now settle real EOF or the older active
callback before expecting later capture-order output. The conflicting-overlap
fixture retains exact output/loss assertions while accounting for both active
and parked detached leases.

Final full affected race suites pass in ordinary builds (email 1.342 s,
hunter 38.518 s) and LI builds (email 1.346 s, hunter 38.971 s). Publication
ownership, cancellation and late-selector races pass three repetitions. The
original multiprotocol ordering regression passes twenty race repetitions.
Final combined `make test`, `make build-matrix` and `make verify-no-li` all pass,
including dedicated LI tests and every supported non-CUDA role/LI build and
vet partition. CUDA linking remains unrun without a configured CUDA toolchain.
No dependency, public schema, signing-input or durable-store format changes.

This repair completes two verified tasks. Checklist accounting is now 235
checked and 110 open; broader shared-pipeline and tap-parity work remains open.

### Native HTTP tap integration and compatibility decision

Dedicated `tap http` must use shared bounded HTTP reconstruction before local
or management field selection. Exact originals keep their captured predicate
lifetimes and grouped completed-owner requirements. The existing native local
content filter remains mandatory under independently captured IP or no-filter
management authority. Canonical processor HTTP events use the same detached
ports, header/body limits and immutable local filter; their reconstruction does
not manufacture new management authority. Each processor lifetime has its own
event producer identity, so changing an immutable profile cannot reuse an older
delivery identity. No wire, signing-input or retained-store revision changes.

Typed tap settings retain their existing keys, defaults and single-pattern
surfaces, with explicit flag/environment/YAML precedence and one-time pattern
file loading before runtime side effects. Native buffer/session/header controls
use the existing hunter HTTP limits and defaults. Nonempty keylog file or pipe
settings are rejected before file access: the old tap options only wrote unused
configuration and never installed decryption or authorized key delivery. Live
capture-policy changes must join old native HTTP workers before the processor
barrier and rearm a fresh owner before capture resumes. Ordered source prefixes,
physical context consistency and configured aggregate resource limits remain
mandatory, including saved native page/context ownership. Reservation minima
derive from bounded representation requirements, without performance gates or
new default resource targets.

- [x] Resolve HTTP tap selectors, ports, body and native resource settings immutably before runtime side effects; reject unsupported HTTPS modes and snapshot selected files once.
- [x] Share native HTTP captured-predicate selection and exact-original publication with tap, preserving grouped owner conjunction, direct alternatives and final lifetime guards.
- [x] Integrate native HTTP tap EOF/replay and live policy-boundary ownership; enforce source/prefix/generation isolation and configured aggregate reservations through native queues and leases.
- [x] Preserve global captured-original order across HTTP flows whose messages finish at different times, including unselected predecessors, independent packet selection and resource refusal, without a second unbounded output queue.
- [x] Align typed processor HTTP analysis with tap ports, limits and local completed-message selection; verify actual output, policy replacement, replay and resource refusal, and update documentation and translations.


Native HTTP tap verification

Tap resolves every selected HTTP setting without global configuration writes,
validates native and canonical limits before runtime side effects, and loads
all selected pattern files once. Explicit false and empty settings preserve
precedence. Unsupported nonempty keylog modes fail before selector I/O or debug
startup. The detached profile drives capture ports, native selection and
canonical HTTP/file observations, including configured plaintext HTTP on port
443. Processor construction validates and clones the profile before opening
resources; each processor lifetime retains a distinct event producer identity.

The shared provider preserves captured management lifetimes, grouped owner
conjunction and independent packet alternatives through admission and final
sealing. Native local content restrictions remain mandatory. Physical source
facts and ordered decoded prefixes fence interpretation, and capture-generation
changes cannot borrow an older incomplete message. Live policy replacement
joins native publication before downstream settlement, then installs a fresh
HTTP owner before capture resumes. Replay applies its final observation
high-water before EOF can expose queued tails. Unknown replay time does not
substitute wall time; an explicitly known zero-valued timestamp remains valid.

Global publication order uses intrusive links on already charged originals.
Later ready flows wait behind unresolved predecessors without a second packet
queue. Parked independent leases keep their captured permission and packet/byte
charges through unrelated HTTP framing failure, while final guards still deny
withdrawn lifetimes. Active publication and queued originals pin ended framing
owners until custody transfers or cancels. Semantic-only failures remain
observable without manufacturing raw packet loss; invalidated originals and
pre-admission refusal are counted once. Subsequent packets in a failed HTTP
generation may still use their own independent raw permission, but cannot
bypass local content filters or recover semantic authority.

Actual source-to-processor-to-PCAP regressions verify split/coalesced messages,
all local selector categories, management host/URL/IP alternatives, custom
ports, repeated passes, original bytes/timestamps/order, withdrawal and
remove/re-addition, quota refusal and complete reservation release. Cross-flow
cases include selected, unselected and EOF-incomplete predecessors. HEAD,
informational responses, CONNECT and 101 preserve their captured framing
boundaries without treating later opaque bytes as an integrity failure of
already completed originals. Invalid UTF-8 in unrelated optional enrichment is
omitted after selection without dropping authorized originals or replacing it
with matching text; opaque body bytes remain unchanged. Canonical response and
file observations use the same configured preview and completed local filter.
The real native policy-owner adapter also proves that an old request prefix
cannot complete after rearm and every retired generation releases its bytes.

Focused native HTTP, shared-provider, source-policy, replay and tap output races
pass three repetitions in ordinary and LI builds. Existing hunter HTTP
selection, actual ingress and finite EOF races pass three repetitions in both
builds (3.367 s / 3.633 s). Full tap/hunt command race suites pass once per build;
full processor and event-analysis race suites also pass. Repeating whole CLI
packages in one process exposed existing global-fixture state retention; the
unchanged fixtures pass once per process, while the affected focused suites are
independently repeatable. The HTTP CLI contract includes the three new native
resource controls and truthful keylog help in both ordinary and LI editions.

Manual checks and all edition builds pass with all 6,455 current messages
translated in German and Catalan. Fifteen affected page/edition combinations
pass rendered review, including tap HTTP configuration, canonical analysis and
accurate HTTPS limitations. Independent publication-custody and configuration
review found no remaining substantive defect.


Final HTTP tap qualification

The final combined `make test`, `make build-matrix` and `make verify-no-li`
pass after the independent native mail ordering repair, including dedicated LI
tests and all supported non-CUDA role/LI compilation and vet partitions. Full
standalone tap command/HTTP/hunter race partitions also pass in ordinary and LI
builds. CUDA link qualification remains unrun without a configured toolchain.
The manual content and translations retain the verified all-edition build and
rendered review results recorded above. No dependency, public schema,
signing-input or durable-store format changes.

Dedicated native HTTP tap parity is verified. These five completed tasks bring
checklist accounting to 240 checked and 110 open. Broader shared-pipeline and
tap-parity rows remain open for other protocols and shared paths.


### Heartbeat cancellation cause preservation

Required native email tap qualification exposed
`TestFiniteHunterFinalStatusFailurePreservesSourceCauseAndCustody/caller_cancellation`:
the corrupt source error remained joined, but final status publication returned
`heartbeat generation unavailable` without `context.Canceled`. The generic
finite-source fixture does not install native mail or the SMTP analysis profile.
The heartbeat and offline lifecycle files were unchanged when this failure was observed.

The original fixture passed twenty isolated repetitions on unchanged committed
code, consistent with a scheduling-dependent failure. A temporary diagnostic
against that same committed code reproduced the exact error at a retired lane:
when cancellation and lane completion are both ready before request admission,
the lane branch returns its terminal error without checking caller cancellation.
The manager's no-lane owner-completion branch has the same missing precedence
check; the post-admission wait already preserves cancellation. A periodic report
can satisfy the fixture's final-status barrier before its explicit final request
is admitted, which exposes this window during shutdown.

The user approved this repair on 2026-11-13. Preserve the existing source-error
join, exact stream-generation ownership, cancellation joins and durable custody.
Only caller-error precedence at pre-admission terminal branches needs repair;
neither a passing retry nor weakened fixture expectations resolves the defect.

- [x] Preserve caller cancellation/deadline causes when heartbeat publication meets a retired lane or owner before admission, without changing generation or stream-join ownership.
- [x] Add controlled cancellation/retirement regressions, preserve the existing finite-source error/custody checks, and pass focused races plus the required repository qualification before committing.


Both pre-admission terminal branches now check the caller's context before
returning lane/owner unavailability. Controlled regressions cover simultaneous
cancellation or deadline with a retired lane, no-lane owner retirement and a
periodic report blocking explicit request admission. An active caller still
receives the actual owner failure. Stream receiver retirement still joins; no
source-error, custody or existing fixture expectation changed.

Full connection race suites pass in ordinary and LI builds (3.373 s / 3.320 s).
Focused cancellation races pass three repetitions, and the original finite
source/final-status error-and-custody regression passes twenty race repetitions
(30.774 s).

The final required `make test`, `make build-matrix` and `make verify-no-li`
pass, including dedicated LI tests, supported role/LI build and vet partitions,
and non-LI implementation exclusion. The initial final-suite retry met a
transient fixed-port collision at `127.0.0.1:50068`; it cleared without a source
or fixture change, and the complete qualification then passed. CUDA link checks
remain unrun without a configured toolchain. Checks used the committed API
baseline through an overlay, preserving unrelated API drafts untouched.

These two verified repairs bring checklist accounting to 242 checked and 110
open before the separate native email tap increment. Broader lifecycle and
shutdown-coordinator tasks remain open.


### Native email tap integration

Dedicated `tap email` must use the shared bounded native SMTP, POP3 and IMAP
processor before local or management field selection. One capture lifetime owns
one aggregate mail store and worker budget across enabled protocols. Shared
captured predicate proofs, global original publication order and retained
release callbacks must reach local producer sealing. Policy replacement joins
the old native owner before the processor barrier and installs a fresh owner
before capture resumes. Replay high-water and file/epoch scope remain distinct
from authorization and predicate lifetime.

Typed tap configuration retains its single-pattern and pattern-file surfaces,
with explicit CLI/environment/selected-YAML/default precedence and one-time
file loading before runtime side effects. Default protocol remains `all`.
Plaintext server defaults become SMTP 25/587, IMAP 143 and POP3 110; previously
listed implicit-TLS ports never supplied encrypted completed-message analysis.
Explicit implicit-TLS requests, overlapping protocol ports and ineffective
protocol-specific settings must fail before startup. Mailbox and command
selection follows the native IMAP/all completed-message contract; POP3 command
selection must not be advertised as working. Native bounded body matching now
covers the selected plaintext protocols. Canonical SMTP body/file analysis
remains separate from POP3/IMAP packet capture and uses the existing shared
analyzer, not another event parser or queue.

An immutable SMTP analysis profile supplies configured server roles and local
completed-message selection to the canonical processor path. Custom ports,
including ports conventionally used by other protocols, must retain SMTP
framing without trusting transported Email metadata as completion authority.
POP3/IMAP metadata cannot manufacture SMTP hints or events. The existing common
TCP/application retention envelope remains in force; unsupported body-preview
sizes must fail during preflight rather than be silently clamped. No new
performance gate, wire revision, signing input or durable-store format.

- [x] Share bounded captured mail selection and final publication with tap while preserving hunter transport behavior and pure-role build isolation.
- [x] Resolve tap email ports, selectors, files and body settings immutably before side effects; reject unsupported or inapplicable requests and preserve explicit clearing values.
- [x] Integrate one scoped native mail owner into tap source EOF, replay and live policy replacement, preserving global exact-original publication and aggregate custody.
- [x] Align canonical SMTP server roles, completed local selection and bounded preview with the detached tap profile; prevent POP3/IMAP metadata from asserting SMTP completion.
- [x] Verify actual tap packet/event output across protocols, custom ports, selection lifetime changes, replay, refusal and terminal cleanup using focused race regressions and required role/LI checks.
- [x] Update command/manual behavior and all configured translations, render affected editions, and commit verified implementation with checked tasks and evidence.


Native email tap verification

The shared mail selection provider now serves hunter and tap through the same
captured, grouped all-owner proofs and final immutable-policy checks. Hunter
transport remains behind its role tag. A tap capture lifetime owns one bounded
native SMTP/POP3/IMAP store; EOF, replay, policy replacement and shutdown join and
release that owner before publication barriers. Actual source-to-processor PCAP
regressions verify exact originals, global cross-protocol publication order,
custom ports, selector lifetimes, pass/epoch separation, refusal accounting and
terminal custody. Independent original-local IP selection remains available.

Typed tap email configuration resolves CLI, exact documented environment,
selected YAML and defaults before side effects, loads selector files once and
preserves explicit clearing values. Plaintext roles, ambiguous ports, inactive
settings, strict decimal counts and actual preview envelopes are validated.
SMTP/all use the existing canonical application envelope; pure POP3/IMAP retain
their native bounds. The detached canonical SMTP profile requires completed
local predicates, respects custom server roles and preserves UTF-8 preview
boundaries when a larger separate log preview is enabled. POP3/IMAP projections
cannot assert SMTP completion.

Full affected tap, hunt, mail, hunter, processor, source, event-analysis and
configuration race partitions pass in ordinary and LI builds. Focused native
mail source, ordering, policy/replay, shared-provider and SMTP selection races
pass three repetitions in both builds. Final strict-flag and UTF-8 boundary
regressions pass, including the ordinary/LI pure-tap help contracts. Independent
configuration, publication-custody and source-owner review found no remaining
substantive defect.

Manual checks and all three edition builds pass: all 6,517 current messages are
translated in German and Catalan. Fifteen affected page/edition combinations
pass desktop/mobile rendered review, with exact environment mappings and
truthful plaintext, body-selection and canonical SMTP limitations.

The final combined `make test`, `make build-matrix` and `make verify-no-li`
pass after the independent heartbeat cancellation repair, including the full
ordinary integration suite, dedicated LI tests, supported non-CUDA role/LI
compilation and vet partitions, and non-LI implementation exclusion. A transient
fixed-port collision cleared without a source or fixture change before the
passing complete run. CUDA qualification remains unrun without a configured
toolchain. All checks preserve the two unrelated API drafts through an overlay
of their committed baseline; no public schema, wire revision, signing input or
durable-store format changed.

These six verified native email tap tasks bring checklist accounting to 248
checked and 110 open. The umbrella shared-pipeline, tap-parity and mail-resource
rows remain open for other paths and aggregate qualification.


### Tap VoIP local SIP-user selection

`tap voip` currently binds its local SIP-user key but initializes only a legacy
process-global surveillance map. The active native UDP and TCP paths receive an
application filter that bypasses that map. The local request must become an
immutable capture-lifetime restriction, resolved before debug/runtime side
effects and applied consistently to completed SIP messages and their existing
scoped call/media inheritance. Local selection remains conjunctive with the
applicable managed selection policy; it supplies no invented management IDs or
signed authority. Signalling `all` cannot bypass an explicit local restriction.

Preserve exact call/source lifetimes, captured policy proofs, bounded SIP
retention and final queued-publication checks. Already accepted queued output
must retain its captured local evidence through normal call completion, while
managed revocation continues to invalidate its existing captured proof. Empty
local configuration preserves existing no-filter policy behavior. Replay and
independent runtime instances cannot share a local selector or call allowance.

- [x] Resolve canonical and deprecated SIP-user command/config inputs with explicit CLI/environment/selected-YAML/default precedence, empty clearing and early validation; remove tap's global surveillance mutation.
- [x] Share immutable matching with existing SIP-user phone/wildcard semantics and apply the local restriction to native UDP and reassembled TCP selection without replacing managed proofs or call lifetimes.
- [x] Preserve local selection through scoped signalling/media inheritance, non-default signalling/media policies, queued publication, replay and terminal release using bounded existing owners.
- [x] Verify effective settings and actual selected packet output, independent managed alternatives, segmented messages, lifetime changes and multiple runtime instances with focused races and required role/LI checks.
- [x] Update affected command/manual behavior and all translations, validate rendered editions, and commit verified code with checked plan evidence.


Tap VoIP local selection verification

Tap command preflight now resolves its own immutable SIP-user selector before
runtime/debug side effects. Explicit canonical or deprecated CLI values take
precedence over the exact documented environment variable, selected YAML aliases
and the empty default. Empty values clear lower sources; conflicting aliases,
invalid scalar/list syntax and malformed patterns fail safely without printing
selector values. Wildcard matching requires an available captured identity
field. Existing phone/wildcard semantics are shared with the legacy matcher, while tap no longer mutates the
global surveillance list.

Completed UDP and reassembled TCP messages apply the local restriction before
sticky selection, registry observation or independent signalling export. Local
call eligibility belongs to the existing bounded native state and exact private
source/dialog lifetime. Timeout, completion, pending eviction, replay replacement
and call reuse cannot renew it. Frozen accepted receipts survive ordinary queued
completion/expiry; current managed predicate proofs still control final output.
The source gate precedes learned-rule, remote and IP fallback paths. Processor
media requires the captured local dialog and exact current remote tags/domain;
remote lifetimes remain distinct, and local SDP cannot replace processor endpoint
authority.

A directly permitted packet from an incompatible dialog can be exported without
owning the sibling call. Explicit stateless registry results require current direct
selection permission, defer sticky/metadata commits, suppress ownership callbacks
and cannot complete or grant media to that sibling. Native TCP selection borrows
the processor's existing bounded proof store instead of maintaining another
late-committed map. Default shared-flow consumers keep their existing ordering.
Retained parser/state/attachment claims release through the existing ownership
graph, including stateless results and refused output.

Actual source-to-processor PCAP regressions cover UDP and split/persistent TCP,
local matches/misses, managed IP and empty-policy alternatives, signalling
matched/all/none, compatible and incompatible dialogs, orphan/ambiguous media,
expiry, repeated passes and independent runtimes. Processor-media conjunction is
exercised with a trusted resolver fixture; exact rule subscription/tag refresh
has separate real-store regressions. These tests do not claim new signed-wire or
privileged eBPF qualification. UDP assertions preserve original bytes, lengths
and capture time; TCP assertions preserve its existing synthesized complete
message and provenance contract. Broader original-TCP representation work
remains open.

Focused actual-output, configuration, matcher and shared-flow authority races
pass three repetitions in ordinary and LI builds. Native registry/bridge tests
verify sibling endpoint, terminal and proof isolation, direct-managed refusal,
retirement/reuse, pending expiry/eviction, retained charge and legacy callback
behavior. Full affected command and native/source/admission/shared-flow race
partitions pass in both builds. Independent configuration, scope, retention and
publication review found no remaining substantive defect in this increment.

Manual checks and all three edition builds pass with all 6,520 current messages
translated in German and Catalan. All eighteen affected desktop/mobile paragraph
renderings were reviewed across the three editions; command examples, keys,
links and heading identifiers remain intact. No dependency, public schema, wire
revision, signing input or durable-store format changed.


`make test` passes, including the full ordinary integration suite and dedicated
LI package tests. Final `make build-matrix` and `make verify-no-li` pass for all
supported non-CUDA role/LI compilation, vet and non-LI exclusion partitions.
A new regression's accidental dependency on a hunter-only test helper was
removed; its self-contained tap and tap/LI race runs pass three repetitions.
CUDA qualification remains unrun without a configured toolchain. The two
unrelated API drafts remain untouched and were excluded from these checks with
an overlay of their committed baseline.

These five verified tasks bring checklist accounting to 253 checked and 110
open. The broader shared-pipeline and tap-parity rows remain open for their
remaining paths and aggregate qualification.


### Authenticated event receiver binding compatibility decision

Event delivery will bind retained producer sessions to an explicit logical
receiving service and its pinned SHA-256 SubjectPublicKeyInfo fingerprint.
Endpoint addresses remain routing choices within that binding. The existing
event ACK continues to mean the configured immediate receiver's admission or
WAL custody according to the negotiated profile; it does not assert a signed
central or downstream-consumer receipt. Processor upstream forwarding owns a
separate explicit receiver binding and must preserve its retained historical
binding across route changes. No simultaneous multi-destination capture is added.

A versioned gRPC metadata contract carries the requested receiver identity and
receiver's configured identity. Both peers reject missing, duplicate, malformed
or unsupported binding metadata for an explicitly bound session. The sender
requires verified TLS and the pinned peer key before exposing any event payload,
releasing readiness or persisting offered progress. Unsupported old peers cannot
silently downgrade a bound stream. Existing event protobuf fields and signature inputs remain unchanged.

Bound session policy and spool/checkpoint format version 2 persist destination
and pinned authority alongside the existing source/session identity, sequences,
records, exact loss coverage and offered history. Legacy destination-less backlog
cannot acquire authority from present endpoints or configuration. It remains
untouched with an actionable error; operators retain the old deployment to drain
it or preserve the directory separately. An empty legacy store may start a new
producer identity under an explicit binding. Old readers must reject bound state;
no unsupported downgrade or automatic relabeling is allowed. Receiver WAL state
must likewise retain its configured destination rather than infer historical
ownership at reopen. Commit uncertainty and exclusive ownership remain intact.

- [x] Implement destination-bound versioned event session policy and durable spool recovery, preserving legacy backlog and exact loss/offer identity through failed commits.
- [x] Implement strict authenticated receiver metadata negotiation with pinned verified TLS before event payload, readiness or offered-state mutation.
- [x] Wire explicit immutable receiver binding through hunter, processor ingress and processor upstream configuration and reconnect paths.
- [x] Bind receiver WAL ownership and upstream retained work to their configured logical receiver; reject unrelated route or authority replacement without relabeling backlog.
- [x] Verify old/new negotiation, same-destination reconnect, wrong destination/key, legacy recovery, failed persistence and actual receiver ACK custody with focused races and required build checks.
- [x] Document receiver-scoped custody, settings, migration and downgrade behavior in command/manual references and every translation, then commit verified implementation and checked plan evidence.


### Dispatcher counter saturation and current-owner observation

Every dispatcher cumulative enqueue, sink-fanout, queue-drop, sink-error and
identity-refusal addition now saturates at the unsigned 64-bit maximum. The
sticky dispatcher-wide marker is separate from the narrower refusal marker;
reaching an exactly representable maximum alone does not assert overflow.
Existing ordinary, atomic-batch and lossless admission, exact drop notifications,
queue capacity and caller custody semantics are unchanged. Read-only stats do
not reset counters or consume work.

Hunter queue-loss sampling uses an overflow-safe sum and preserves the run
collector's cumulative history across dispatcher replacement. Current-owner
selection and the detached snapshot remain under the event lifecycle lock;
a delayed finite finalizer cannot rebase the sampler onto a retired dispatcher.
Tap carries the dispatcher's overflow observation into the native source marker,
including when the final aggregate itself remains representable. Overflow in
nonloss populations never manufactures a final event or packet loss.

Actual admission, atomic refusal, input/sink queue pressure, two-sink fanout,
exact identified notification and eight concurrent sink-error workers exercise
exact-maximum and overflowing arithmetic. Focused and full events race suites
pass three repetitions. Final affected ordinary and LI race suites pass for
events, hunter, hunter statistics and processor. The deterministic A-to-B-to-C
regression rejects a delayed A finalizer and retains exactly one observation of
each owner's loss count. Independent review found the stale-owner issue and
confirmed its repair and lock ordering.

The required full ordinary and dedicated LI tests, supported non-CUDA role/LI
compilation and vet, and non-LI implementation exclusion pass. These checks use
an isolated source overlay excluding the unrelated API drafts and the pending,
unapproved destination/recovery drafts; they qualify this independent telemetry
increment, not the unfinished destination upgrade. No public schema, signing
input, storage format, dependency or setting changes. CUDA qualification remains
unrun without a configured toolchain. Existing manual saturation and stage-unit
contracts remain applicable; the dedicated counter documentation records this
owner's completed boundary. Broader lifetime, loss-taxonomy and common-snapshot
rows remain open.


### Runtime-owned analysis counters and deterministic LI continuity

Direct runtime observation, emission/refusal, invalid, reconstruction, TLS,
DNS-notice and runtime-owned SSH cumulative counters now saturate. A runtime
object has its own diagnostic CounterEpoch, independent of capture, detector,
policy and producer identities. Exact maxima remain representable without an
overflow claim. Counters and the sticky OwnedCountersSaturated marker survive
expiry, EOF, reset and close. Gauges and authority generations retain their
existing semantics. A once-only nonblocking overflow observer latches hunter
and processor parent markers, preserving overflow across analysis replacement
without fabricating analysis loss or missing packets. Separately owned
retention-budget, DHCP/NTP, inventory and DNS tracker counters remain outside
this completed boundary; the broader cumulative and common-snapshot rows remain
open. Retention refusal classification still requires a separate outcome API.

Near-maximum regressions drive actual concurrent observation/snapshots, ordinary
and lossless output refusal, TLS/ECH completion, DNS notice refusal, SSH framing
and capacity rejection, and reassembly gaps. The full analysis race suite passes
three repetitions; affected ordinary and LI races and native virtual-status
regressions pass. Independent review found no related defect. The approved LI
continuity fixture repair controls only the duplicate-evidence clock, removes
wall-time assumptions between signature/LI processing steps, and explicitly
checks suppression inside the window and retention at its boundary. Its four
typed/legacy and enabled/disabled configurations pass three race repetitions;
authorization clocks, expiry waits and exact output assertions remain intact.

Required make test passes, including all-tag integration and dedicated LI
packages. Supported non-CUDA role/LI compilation and vet, plus verify-no-li,
pass. These checks use an isolated source overlay excluding the unrelated API
drafts and unfinished destination/recovery work; they qualify this independent
counter increment. No schema, signing input, storage format, dependency or
setting changes. Existing manual counter contracts remain applicable. CUDA
checks remain unrun without the configured toolchain.


### Retention refusal outcomes and observational duplicate status

Reservation ledgers now saturate their six cumulative refusal fields within a
separate diagnostic epoch and retain a sticky overflow marker. Used, peak and
limit gauges, rollback, release and resource admission remain exact. Explicit
per-observation outcomes count actual refusal attempts, including independent
inventory and semantic decoding attempts for one packet. Hunter accounting no
longer subtracts cumulative snapshots. DNS TCP completion explicitly distinguishes
malformed input from quota refusal even after decode diagnostics saturate.
Runtime and parent overflow markers survive owner replacement; once-only parent
notification occurs after nested locks and operation-local outcomes unwind.
Snapshots do not publish refusals or callbacks. No new packet-loss taxonomy or
fabricated event sequence coverage is introduced.

Duplicate-evidence diagnostics now saturate all thirteen cumulative decision and
claim counts while preserving exact entry/contributor/byte charges. Stats is a
pure detached observation: it cannot expire a claim, close its completion channel
or release state. Explicit Sweep, Begin and claim Commit own expiry. A nonzero
numeric diagnostic epoch remains with the detector, independently of capture or
authority. Additive management fields 14 through 18 report claims, expired and
expired-pending counts, epoch and optional saturation. Existing fields 1 through
13 and their units are unchanged. Protobuf and JSON retain absent/false/true
saturation meaning; a frozen legacy descriptor verifies old/new wire behavior
and unknown-field preservation. No raw/event schema, signature-input, durable
format, dependency, default or resource-limit change is included.

Actual malformed and quota-refused DNS frames, multiple/concurrent observation
outcomes, saturation boundaries, callback isolation and reservation release pass
focused regressions and three full eventanalysis race repetitions. Actual
detector decision/claim/expiry paths qualify every cumulative field and prove
concurrent snapshots cannot retire pending ownership. Processor status and native
overflow projection regressions pass. Independent review found no substantive
defect. Final affected ordinary and LI race suites, required make test, supported
non-CUDA role/LI compilation/vet and verify-no-li pass through the isolated source
overlay excluding unrelated API and unfinished destination/recovery drafts.
CUDA checks remain unrun without their configured toolchain. Command/counter
documentation and the affected English, German and Catalan manual content are
updated. Manual checks and all editions build; all 6,521 current messages are
translated in each catalog. Broader imported-tracker, stage accounting, metric
snapshot and aggregate qualification rows remain open.


### DHCP/NTP association diagnostic lifetimes

DHCP's four and NTP's six cumulative association diagnostic counts now saturate
with separate per-tracker epochs and sticky overflow markers. Reaching an exact
maximum alone does not assert overflow. Entry/byte gauges, recency, exchange
sequence, association IDs, ambiguity, ordering, expiry and eviction decisions
retain their existing semantics. Reset and ResetDomain clear the appropriate
state while preserving that tracker's epoch and cumulative diagnostics. Runtime
Reset creates new tracker owners and new diagnostic epochs; their counts must
not be compared across that replacement.

Immutable constructor observers report each child's first overflow under its
existing mutex and only record runtime scalar state under the already-held
runtime lock. Public parent notification occurs once after nested locks unwind.
The runtime's separate AssociationCountersSaturated marker survives tracker
replacement; hunter and processor source parents retain the observation across
runtime replacement. Reading Stats never expires state, clears markers or
invokes observers. Overflow does not manufacture analysis loss or dropped
packets. Observer wiring remains outside serializable policy and fingerprints.

Actual association operations exercise all ten cumulative fields at exact-max
and overflow boundaries, including NTP's distinct missing/late branches. Tests
preserve association outcomes, gauge limits, recency, detached/concurrent
snapshots and domain/reset lifetimes. NTP's full race suite and focused runtime
lifecycle/native projection regressions pass three repetitions. Final affected
DHCP, NTP, eventanalysis, hunter and processor ordinary/LI race suites pass.
Independent review found no defect. Required make test, supported non-CUDA
role/LI compilation and vet, and verify-no-li pass using a current-HEAD source
overlay excluding unrelated API and unfinished destination/recovery drafts.
Counter documentation and the affected English/German/Catalan manual content
are updated; manual checks and all editions build with all 6,522 current messages
translated in each catalog. CUDA checks remain unrun without its toolchain.
No schema, signing-input, durable-format, dependency, setting or default change
is included. Other imported trackers, scoring evidence, stage accounting and
common snapshot qualification remain open.


### Finding coverage ledger snapshot

The [public ledger](../research/hunter-completeness-coverage.md) maps all 32
baseline findings to committed behavior, source paths, focused regression names
and remaining scope at `1d007cb7`. Twelve findings have a bounded implemented
profile and twenty remain partial; this classification is not plan completion.
The ledger separates prior executed package/suite results from regression
pointers not individually rerun for this documentation increment, and marks
unsupported, privileged live/backend, CUDA and full cross-product qualification
explicitly. Exact committed schema, signing and storage blobs identify the
reviewed artifacts. All 32 headings, identifiers, source/test paths, named test
declarations and document links pass integrity checks. No product tests were
rerun for this documentation-only increment. Underlying broad implementation
and qualification tasks remain open.


### Authenticated event receiver binding and recovery

Hunter and processor/tap upstream reliable event delivery now require an
explicit logical immediate receiver and pinned SHA-256 TLS leaf SPKI, alongside
verified mutual TLS. Processor/tap reliable ingress requires its configured
logical destination. Shared strict settings preserve flag/environment/file
precedence, reject partial pairs and non-string values, and reject identifiers
that ordinary gRPC metadata cannot transmit. Direct live constructors reject
unsupported profiles before persistent effects. Bound modes cannot fall back
to raw packets; explicit unbound memory-only compatibility remains available.

Version-1 metadata negotiation authenticates headers and peer before Open,
payload, readiness or offered progress. Each upstream route reauthenticates
after the payload-free readiness probe. Same-destination/key reconnect and
equivalent endpoints preserve retained producer/session identity. ACK custody
continues to belong to the configured immediate receiver; no signed central or
downstream receipt is introduced.

Bound sender session policy/manifests/journals use version 2. Bound receiver
checkpoints use version 3, retaining the underlying custody version, with an
incompatible destination-bearing WAL header. Old readers reject bound formats.
Read-only ownership checks precede repair, truncation, synchronization and
cleanup. Legacy nonempty backlog refuses unchanged; empty legacy sender state
may create a new bound producer. Binding remains immutable after drain. Failed
and uncertain commits preserve records, exact losses and offered history. A
completed receiver binding refuses missing checkpoint/WAL custody rather than
reinitializing it; checkpoint-only interrupted initialization remains recoverable.
No event protobuf schema, receipt signing input or dependency changes are made.

Focused spool, receiver, upstream authentication/replay, finite hunter and real
processor pause/loss/reconnect/hierarchy races pass three repetitions. Existing
reliable fixtures retain reliable custody and now use real mutual TLS and
explicit bindings; pure analysis-demand/security tests explicitly select their
non-custody memory-only profile. The paused-WAL assertion excludes only the
preexisting format header and still proves no ordinary batch append under PAUSE.
Independent review found and resolved non-ASCII metadata IDs, completed-binding
WAL corruption recovery and the direct live profile-validation bypass.

Final ordinary affected races pass for command utilities, hunt/process/tap,
binding, event forwarding, connection and spool; full hunter and processor races
also pass (processor 19.566s). Final affected LI races pass for all these
packages plus upstream (processor 154.953s). `make test` passes its all-tag
integration suite and dedicated LI packages; `make build-matrix verify-no-li`
passes supported builds, vet and LI exclusion. Qualification uses the unchanged
committed event API schema. CUDA and
privileged live-capture/backend qualification remain unrun.

Command references and the English manual describe settings, receiver custody,
migration, downgrade and failure behavior. German and Catalan each translate all
6,547 current messages; `make manual-check` and every-edition `make manual` pass.
The existing mdBook/gettext version warning does not prevent the build. The
[coverage ledger](../research/hunter-completeness-coverage.md#hc-26-follow-up)
records focused results and exact new source/storage blobs. Durable access
blocking, authenticated re-enable, administrative purge and broader phase-8/13
qualification remain open.


### Raw destination-access foundation

Destination access is distinct from current selection and transport reachability.
The local access setting has enabled/blocked values, with enabled as the default;
only an explicit enabled request plus successful current authentication/open to
the same logical destination and custody scope may clear a persisted block.
Transport outages and malformed/untrusted responses cannot establish revocation.
Reasons are bounded symbolic values, never arbitrary credential-bearing server
messages. Every block obtains a new persisted generation so an earlier successful
authentication callback cannot clear a later rejection.

Raw checkpoints use an optional version-1 destination-access extension.
Their existing base versions 1–4 retain their epoch/provenance/retirement meaning.
Once present, the extension remains after re-enable and epoch rotation. Earlier
readers reject its unknown checkpoint field using their existing strict JSON
decoder before recovery cleanup; no unsupported downgrade is permitted. The
existing private/encrypted checkpoint transaction owns this state, preserving
commit/uncertain outcomes and custody. Legacy stores without the extension remain
readable with their established enabled interpretation until an access mutation.

New reliable production and final payload admission must observe the block. A
payload admitted before the block may still complete authenticated receipt
processing. Blocked retention remains bounded by its original expiry/size policy;
exact loss must commit before ownership release. Payload-free controls are
permitted only on a still-authorized transport. Event persistence and command/
authentication wiring require their own verified increments; no ineffective
access flag is exposed while those boundaries are unfinished.

The [storage and caller contract](../design/raw-destination-access.md) describes
the internal API, publication outcomes and unsupported downgrade. This increment
does not change manual or command behavior. The two checked phase-8 routing and
legacy-recovery tasks are supported by `13ce481a` and its qualification above:
the configured immediate receiver owns custody, reliable endpoints must prove
the same destination/key, and ambiguous retained legacy state refuses unchanged.
The broader binding/fingerprint row remains open: the complete session policy
compares its separate binding fields, while the analysis fingerprint remains
analysis-only. Access persistence in the event store, command/authentication
wiring and administrative purge remain open.

- [x] Persist and recover versioned raw destination-access state under the existing checkpoint owner; preserve it through epoch/provenance/retirement changes, fence enqueue and final send, and retain valid receipts and bounded expiry/loss handling.
- [x] Wire explicit local access intent, authenticated failure classification and same-destination re-enable through hunter/processor/tap command, producer and connection lifetimes before advertising the capability.

This follow-up is complete. The later destination-control increments wire hunter
raw/events and processor/tap upstream events through their owned command, producer
and stream lifetimes. Current receivers issue raw grants only; an authenticated
denial issuer remains separate work. The preceding limitations describe the
foundation increment at that point in time.


Final focused race tests pass three repetitions for `destinationaccess` (1.013s),
`packetspool` (1.881s) and `hunter/packetforwarding` (4.453s). Coverage includes
private/encrypted restart and all publication outcomes, stale enable after a
failed reblock, exact expiry/loss retention and previously admitted signed
receipts. Sender tests prove both parking without pacing and blocking after
candidate selection but before send; rejected payloads cannot install expected
receipt state or increment send counters. The existing current-capture and
learned-evidence fixtures now use a real retained spool owner, preserving their
original digest/provenance assertions. Qualification uses the unchanged committed
event API schema through a two-file overlay; unrelated API drafts are excluded.
Affected LI race suites also pass for the access model, raw spool, all hunter
packages and hunt/tap commands. `make test` passes both the all-tag integration
suite and dedicated LI packages. `make build-matrix verify-no-li` passes all
supported non-CUDA partitions, vet and LI exclusion. CUDA and privileged live
capture remain unrun. No user-facing configuration or manual content changes in
this foundation increment.

The next event-access increment must use a sticky new storage version: older
event readers accept unknown JSON fields. Access must stay outside immutable
session policy, survive manifest/journal/reset/recovery, and gate final payload
offer even on replay. Loss-only offers and receipts remain distinct. Expiry needs
an explicit blocked maintenance path, and upstream destination ownership must
cover creation of new per-session routes; a per-spool flag alone is insufficient.

### Event destination-access foundation

- [x] Persist versioned event destination-access state outside immutable session policy; preserve it through journal/checkpoint recovery and drained session reset, fence ordinary enqueue and final offer including replay, retain valid receipts and exact losses, and maintain expiry without new production.

The [storage and offer contract](../design/event-destination-access.md) documents
the internal behavior. The first access mutation atomically establishes sticky
sender storage version `3` and a new journal/checkpoint generation. An optional
field would be unsafe because earlier event readers ignore unknown JSON members.
Version `3` requires a valid version-1 access value and strict metadata grammar;
older formats cannot hide an access field. Binding remains a property of policy,
so an upgraded unbound backlog cannot acquire a guessed destination. Full policy
and exact state comparison reject stale enable; unbound sessions cannot enable.

Block requests close the local gate before publication, including known failed
writes. Failed reblocks retain their latch through same-handle recovery. The
access value survives every transaction, large-publication rollback, checkpoint,
recovery and session reset. Sender version `3` does not change event wire bytes,
receipt inputs or receiver checkpoint storage.

Review found and resolved a cumulative-frontier issue: a blocked loss-only ordered
offer must not cross unoffered retained payload. The regression proves refusal
without disk mutation, independent loss admission without ordinary retirement,
and valid loss-only progress after an already admitted prefix. The forwarding
loop parks payload without pacing, checks final durable offer admission, keeps
independent loss reporting separate and accepts valid earlier receipts.

Broadcast access notifications wake idle senders without missed transitions.
Explicit blocked retention atomically commits exact loss before deletion and
continues on a bounded periodic wake without new enqueue. Already assigned
dispatcher events retain exact omission coverage without permanently failing the
sink, allowing authenticated enable to resume its batch sequence. Pending loss
carrier construction still belongs to its existing producer owner; a client
without that owner does not invent identities.

These are internal caller-contract tests, including a real verified TLS peer
state for the bound forwarding unit fixture; they do not establish complete
command/gRPC authentication integration. Downgrade tests reproduce the committed
older reader's version predicates and inspect actual v3 manifest/journal headers;
they do not run an older executable. Command/authentication wiring, shared
destination ownership across upstream route creation and purge remain open.
No ineffective access flag is exposed and no manual behavior changes here.

Final full spool and forwarding race suites pass three repetitions (13.312s and
10.171s respectively), including the idle broadcast/periodic-retention regression
and cumulative loss-offer fix. Focused new storage regressions independently pass
three race repetitions. The [HC-26 event-access ledger](../research/hunter-completeness-coverage.md#hc-26-event-access)
records exact source/storage blobs and qualification boundaries.

`make test` passes its all-tag integration and dedicated LI suites;
`make build-matrix verify-no-li` passes supported non-CUDA builds, package
compilation, vet and LI exclusion. CUDA and privileged live capture remain unrun.
Qualification uses the unchanged committed event schema through the existing
two-file overlay.

Affected LI races pass for all hunter packages, processor/upstream, full processor
(174.902s), and hunt/process/tap commands. Independent review confirms the
cumulative-frontier fix and bounded caller-contract claims. No new wire fields,
dependencies or command/manual behavior are introduced.

Next integration constraints are concrete: upstream's per-session child spools
do not own the shared root, and earlier routers ignore regular root metadata.
Shared destination access needs a persistent exclusive parent owner and a
downgrade fence before child recovery or sender startup; new routes must inherit
its block. Hunter raw production starts before connection setup, and dispatcher
identity assignment precedes sink handling. Gate those owners and preserve
already assigned omissions. Registration currently retains no per-call peer
proof on failures; a bare `Unauthenticated`/`PermissionDenied` status is not
destination revocation evidence. Event stream authentication provides a concrete
same-route successful-open hook, while raw relay/end-authority roles require
their own verified identity decision. These constraints leave the command and
authentication task open.

### Shared upstream destination ownership

- [x] Persist an exclusive destination owner above upstream producer-session spools; preflight legacy custody read-only, inherit blocked child state before sender startup, fence existing/new routes through shared production and custody gates, and preserve root authority after drain or retirement with an explicit downgrade fence.

The [shared ownership contract](../design/upstream-destination-access.md) records
the root checkpoint, lifetime lock, downgrade guard and caller responsibilities.
`destination-access.json` uses version `1` and retains binding plus access across
all node/session children. Existing metadata is validated before lock creation or
recovery publication. Every child is inspected read-only before initial shared
authority and again under root ownership; no sender starts during preflight.
Persisted child blocks are inherited instead of being bypassed by a fresh route.

The reserved `!destination-access-format/!owner/manifest.json` has invalid
event-spool version/generation zero. It sorts before canonical node directories,
so the established older loader refuses before opening producer spools. Tests
exercise that first-directory/child-open path; they do not run an older binary.
Missing authority files, incomplete guard or residual ownership sidecar are
refused instead of initializing enabled state. Wrong binding, malformed metadata,
unknown layout and session symlinks preserve evidence on refusal. New route
provisioning checks directory identity and rejects symlinks.

Shared admission serializes ordinary enqueue and final durable offer against a
block, including cached and recovered work. Healthy blocks still allow exact
assigned omissions, loss-only carriers, expiry and earlier receipts. Separate
custody callbacks retain root lifetime/uncertainty checks: replacing the root
cannot write a child's loss or ACK into a different namespace. Joint enable
checks binding/state, clears historical child blocks while the parent remains
blocked, then commits the parent CAS last. Partial failure keeps the parent shut.
Root ownership is released only after handlers, senders and child spools stop.

Final upstream race suites pass three repetitions (15.075s), including owner
publication outcomes, failed reblocks, empty-root restart, binding refusal,
blocked new sessions, unchanged retained-payload replay through real TLS,
missing authority metadata, legacy/new session symlinks and moved-root custody
refusal. Full ordinary processor races pass (19.984s). Read-only spool preflight
and shared forwarding race suites also pass three repetitions. Independent review
found and resolved the missing-authority and symlink gaps and confirms the final
callback lock order and outcome handling.

Existing integration fixtures now provision private roots and preserve their
original policy, subscription, exact-loss and ACK assertions. Layout checks
exclude only the explicitly reserved guard before counting producer directories.
The root and hashed node directories require existing securestore ownership and
permission rules (`0700` or `0750`); command references and the English/German/
Catalan manual describe the upgrade, complete-root preservation and unsupported
downgrade. Manual checks pass 47 tests; both translations cover all 6,551 current
messages, and every edition builds with translated content verified. Generated
manual output is removed after qualification.

Command access intent, authenticated rejection classification and successful-open
hooks, earlier producer assignment admission and administrative purge remain open.
No access flag or automatic status-code revocation behavior is exposed. Event wire
schema and receipt inputs are unchanged; unrelated local API drafts are excluded
from qualification through the committed-schema overlay.

Final `make test` passes all-tag integration and dedicated LI packages.
`make build-matrix verify-no-li` passes supported non-CUDA builds, package
compilation, vet and LI exclusion. Final affected LI races pass all hunter
packages, upstream (5.825s), full processor (163.493s), and hunt/process/tap
commands. CUDA and privileged live capture remain unrun. The
[HC-26 shared-owner ledger](../research/hunter-completeness-coverage.md#hc-26-upstream-owner)
records exact source/storage blobs and observed checks.


### Upstream event access intent and authenticated connection decisions

- [x] Wire explicit process/tap upstream event destination access through command/config/environment presence, apply operator blocks before recovered senders start, bind a one-time enable request to the startup block and verified accepted Open, persist only authenticated same-stream rejection, and qualify blocked retention independently of successful Open.

`--event-destination-access enabled|blocked` applies to process/tap upstream event
forwarding. The role keys are `processor.events.destination_access` and
`tap.events.destination_access`; the exact environment variables follow those
keys. Explicit controls require a configured, bound event upstream and persistent
spool root. Omitted/default enabled is distinct from an explicit request. Viper
fallback alone supplies no explicit presence; trusted programmatic callers own
any overrides and can construct an intent directly.

Explicit blocked is committed before recovered routes start. Explicit enabled
captures only the startup block. A route observes that same state before its
attempt, then requires actual-stream verified TLS, pinned SPKI, logical receiver
and accepted Open before the current-generation callback can perform joint
child/parent enable. Delayed callbacks, replacement generations and later blocks
cannot renew the request. Recovery registers the complete route set under router
serialization, including with an already connected manager.

Only Send/Recv errors from that verified stream can carry the sealed rejection
marker. `Unauthenticated` and `PermissionDenied` map to bounded persisted reasons;
pre-header errors, bad TLS/binding, other statuses, local callback errors and
independent loss RPC errors do not. A current authenticated rejection cancels the
rejected generation, blocks the shared owner and requests reconnect after the
block attempt. Already admitted sends are canceled with their generation; their
earlier valid custody remains valid.

Send EOF alone is not proof. Cancellation and the joined sole receive owner
preserve an actual verified terminal rejection behind buffered controls; initial
bound Open EOF drains only after cancellation. Unbound Open EOF retains its
compatibility path, and local callback or independent RPC errors cannot borrow
stream authority.

Each route has a joined blocked-retention worker independent of successful Open.
Expiry commits exact pending loss before deleting payload, including while an
authenticated receiver stalls acceptance. Full loss ledgers and publication
failures preserve retained records. Cleanup-only errors retry; fatal faults close
route admission, retain terminal status, account later assigned omissions and
surface through flush, close and retirement. Worker and sender join before child
and parent ownership are released.

This increment does not complete hunter/raw connection wiring, admission before
producer identity assignment, administrative purge or the broader phase-8
verification rows. The [upstream ownership contract](../design/upstream-destination-access.md)
and process/tap references document the implemented scope.


Final `make test` passes the standard all-tag integration and dedicated LI suites.
`make build-matrix verify-no-li` passes supported non-CUDA builds, package
compilation, vet and LI exclusion. Tests use the committed-schema two-file overlay
without `-trimpath`, preserving source/schema lookup by source-inspection fixtures;
the unrelated API drafts remain unchanged.

Full upstream races pass three repetitions (32.861s), and full forwarding races
pass three repetitions (5.801s). Final affected `all,li` races pass all hunter
packages, processor (156.530s), upstream (11.555s), hunt/process/tap commands,
cmdutil and destinationaccess. Independent review covers generation fencing,
route publication, background fault accounting, cancellation and proof provenance.
Manual checks pass 47 tests; both translations cover all 6,555 current messages,
and all three editions build with affected translated prose verified. Generated
manual output is cleaned. CUDA and privileged live capture remain unrun.

This verified increment brings checklist accounting to 271 checked and 108 open.
The [HC-26 intent ledger](../research/hunter-completeness-coverage.md#hc-26-upstream-intent)
records exact final source blobs and bounded evidence; HC-26 remains partial.


### Hunter event access, identity admission and independent retention

- [x] Wire hunter event access intent through flags, environment and file presence; persist operator blocks before analysis, enable only the exact startup block after verified accepted Open, and persist current-policy authenticated rejection before disconnect.
- [x] Gate new hunter event identity assignment under the spool's access/policy lock, preserve exact omissions for already assigned events, and join blocked retention independently of connection setup.
- [x] Record the raw readiness replay boundary through its real parser and reopened custody, and describe the additive fresh-authority protocol required before exposing raw re-enable controls.

Hunter now accepts `--event-destination-access enabled|blocked`,
`hunter.events.destination_access` and
`LIPPYCAT_HUNTER_EVENTS_DESTINATION_ACCESS`. Explicit use requires a configured
processor, bound event destination, verified mutual TLS and persistent spool.
The enabled default does not supply explicit intent. A constructor refuses an
ineffective explicit control before acquiring persistent state.

The access owner captures one startup block. Each connection attempt captures
its full producer policy before authentication. Accepted Open invokes the enable
CAS only under current connection-generation and forwarder ownership. A later
block cannot renew that request. Authenticated same-stream rejection commits its
bounded reason through a policy-qualified block before setup exit or disconnect.
Retired producer callbacks report stale state before inspecting replacement
storage faults, so they cannot fault or mutate the replacement.

Packet analysis checks destination eligibility. The private dispatcher assigner
also holds the spool admission lock during identity allocation, covering timer
expiry and runtime finalization. Blocked unassigned work receives no delivery
identity or fabricated exact loss. Already assigned events still reach exact
omission accounting. Storage faults remain sticky for that producer.

A joined worker enforces blocked retention without a connection or accepted
Open. It commits exact loss before removing expired payload; storage and
loss-capacity failures preserve custody and stop the owner. It joins before
runtime, dispatcher and spool shutdown. Cleanup-only publication errors remain
retryable; mixed hard errors remain terminal.

The raw readiness regression confirms that the same signed zero-sequence receipt
can pass compatibility parsing after block and reopen of the same retained
identity, without clearing the block or altering custody. It supplies no fresh
authorization through a relay. The [fresh raw authentication design](../design/raw-destination-authentication.md)
records an additive nonce-bound authority statement and origin/delegation checks.
That RPC and raw command/connection integration remain unimplemented; no raw
re-enable flag is exposed. Administrative purge and the broad phase-8 tasks also
remain open.

The required `make test` all-tag integration and dedicated LI suites pass using
the committed event schema and untrimmed source paths. Supported non-CUDA
`make build-matrix verify-no-li` checks pass, including package compilation, vet
and LI exclusion. Affected `all,li` races pass hunt, cmdutil and every hunter
package. After atomic policy/status review, hunter (47.526s), eventspool (6.550s)
and upstream (14.436s) races pass again; focused policy/callback races pass three
repetitions (1.041s). Real TLS hunter lifecycle tests pass race ×3 (2.505s), and
connection hook tests pass race ×3 (1.333s).

Two existing post-identity sink-fault fixtures now construct their real sink
independently of the earlier production gate, preserving sink/heartbeat cause
coverage. A separate production-failure regression confirms refusal before
identity allocation. The live-expiry fixture uses a controlled clock so block
publication deterministically precedes asynchronous emission. Ordinary and LI
CLI contracts include the inherited flag and reviewed rendered help.

Manual checks pass 47 tests; German and Catalan each translate all 6,563 current
messages, and all three editions build with affected rendered text verified.
Generated manual output is cleaned. CUDA and privileged live capture remain
not-run. No dependency, signing-input or wire-format changes are introduced.

This verified increment brings checklist accounting to 274 checked and 108 open.
The [HC-26 hunter ledger](../research/hunter-completeness-coverage.md#hc-26-hunter-intent)
records exact source blobs and bounded evidence; HC-26 remains partial.


### Fresh raw destination authentication protocol foundation

- [x] Add an additive bounded nonce-bound raw authentication RPC, domain-separated authority signing and verification, an immutable verified client decision, and registration/generation-fenced receiver and opaque relay transport without changing existing custody signing inputs.

`ReliablePacketService.AuthenticateDestination` uses new request/statement types.
The request offers version 1 and a fresh 32-byte cryptographic challenge bound to
the full retained raw identity, destination and ACK scope. Version, decision,
identity, challenge and authority are signed under a separate domain. Existing
raw open, packet, receipt and retirement fields and their signing inputs stay
unchanged. Unknown fields, malformed identities, oversized input, unsupported
versions, invalid decisions, a different challenge and other authority keys fail
closed. The client bounds RPC messages, privately snapshots values and rejects
canceled responses; unsigned statuses never become typed rejection proof.

The receiver requires the existing verified mTLS source identity and exact
packet-mode hunter registration, or verified relay identity plus configured
origin delegation and current packet registration. Local signing pins that exact
registration. A relay changes only `relay_id`, does not claim custody, and checks
local registration and upstream generation after its bounded network call.
Authentication creates no producer session or retained packet record.

The current receiver issues fresh grants only. It has no separate authenticated
revocation record or destination-permission source that justifies signed denial
issuance. Bad delegation, missing registration, unavailable destination, temporary
policy readiness and API-key interceptor failures remain unsigned errors;
a valid relay cannot obtain a durable denial for an arbitrary victim. The crypto
and client contracts verify both bounded denial decisions, but those tests do not
claim that the receiver already has an issuer for them.

Raw hunter startup intent, atomic generation/pass/stream/identity access-state
publication, protocol/capture quiescence before production, disconnected blocked
retention and explicit command controls remain unimplemented. Initial setup,
finite-pass replacement and sealed retry all need that integration; performing a
challenge in only one stream factory would be incomplete. Administrative purge
and the broad phase-8 rows remain open. The
[fresh authentication design](../design/raw-destination-authentication.md) records
these implemented contracts and remaining ownership requirements.

Focused crypto races pass three repetitions (full packetreceipt suite: 2.322s),
including unchanged legacy receipt vectors, separate signing domains, canonical
encoding and Ed25519/P-256/RSA-2048. The client and authorization regressions pass
race ×3 (1.075s and 1.015s): fresh nonce, replay rejection, exact identity, typed
denial proof, canceled response/entropy, request isolation and bounded calls.

Receiver/relay races pass three repetitions across processor (1.298s), hunter
registration (1.028s), downstream registration (1.028s) and upstream (1.064s).
Actual mTLS direct and relay-to-authority fixtures verify signed grants, origin
proof, victim refusal without a signed denial, unchanged custody files/counters
and local registration replacement while proof is outstanding. Separate upstream
fixtures cover generation replacement, cancellation, opaque response preservation,
response bounds and unsupported peers.

Required `make test` passes the all-tag integration and dedicated LI suites.
`make build-matrix verify-no-li` passes supported non-CUDA builds, compilation,
vet and LI exclusion. Affected `all,li` races pass packetreceipt, auth, raw client,
processor (199.969s), hunter/downstream registrations and upstream. Existing raw
receipt signing input/vectors and event schema remain unchanged. Generated data
code uses protoc 36.1, protoc-gen-go 1.36.12 and protoc-gen-go-grpc 1.6.2; no
runtime dependency is added or updated. CUDA and privileged live capture remain
not-run. No manual content changes in this increment.

A targeted recheck leaves the first broad phase-8 event-binding task unchecked:
ordinary event wire envelopes/losses do not yet project the physical capture epoch.
Destination and SPKI are already part of full session-policy comparison and the
immutable enclosing namespace.

This increment brings checklist accounting to 275 checked and 108 open. The
[HC-26 raw authentication ledger](../research/hunter-completeness-coverage.md#hc-26-raw-authentication)
records exact source and schema blobs; the broader finding remains partial.


### Raw destination access ownership and disconnected retention foundation

- [x] Add full-identity raw spool checks and block publication, with identity comparison before mutable storage faults for both block and enable callbacks.
- [x] Add optional raw connection access hooks at the shared initial, finite-replacement and sealed-retry boundary, with bounded authentication outside locks and exact-owner publication pins.
- [x] Maintain blocked raw custody independently of stream acceptance and packet production, joining the retention worker before spool close.

The connection factory captures an attempt before the payload-free readiness
probe. Authentication follows validated readiness and uses captured setup and
transport values. Publication holds the connection-generation, packet-pass and
transport-owner pins; responses belonging to a replaced owner cannot enable,
block or cancel the successor. Only the two authenticated denial reasons reach
the rejection callback, after cancellation of that exact payload pass. Ordinary
errors and invalid reasons do not publish rejection. Callback failures preserve
their original causes. The caller remains responsible for verifying fresh proof
and applying its full retained-identity and startup-state CAS.

The optional hook remains unset in the current hunter runtime. This increment
does not expose raw access intent or invoke the challenge RPC during ordinary
connection setup. Full raw startup gating, RPC binding and access publication
remain open. Native protocol factories and the separate HTTP factory currently
construct before capture; lazy initial activation must precede concrete filter
capabilities, finite EOF validation and producer construction. Reconnect must
reuse the active native owner, while joined finite rearm retains its original
authority. These dependencies are recorded in the
[fresh authentication design](../design/raw-destination-authentication.md).

Raw spool owner checks compare all identity fields before Closed/Uncertain or
other mutable storage faults. A stale epoch cannot latch a block or surface a
replacement owner's fault. Independent retention reuses configured age and
exact-loss limits: checkpoint publication precedes physical deletion, and
failed/uncertain publication or loss-capacity exhaustion preserves exact custody.
Known cleanup-only failures remain retryable. Expiry neither advances destination
ACKs nor creates another packet sequence.

Focused storage races pass three repetitions (1.737s full packetspool suite).
Raw hook races pass three repetitions (1.380s), including grant and both denial
responses held across generation/pass/stream replacement, callback failures,
readiness ordering and a setup worker delayed beyond controller retirement.
The full connection race suite passes (3.506s). Retention worker races pass three
repetitions in ordinary (1.970s) and LI (1.964s) builds; actual Hunter.Start with
no ready endpoint passes race ×3 (1.427s). Those tests assert preserved access,
identity and ACK state, exact expiry, loss-capacity failure and worker join.

Final frozen-source `make test` passes all-tag integration and dedicated LI
suites. Supported non-CUDA `make build-matrix verify-no-li` passes compilation,
vet and LI exclusion. Final affected `all,li` races pass hunter (38.008s),
connection (3.541s), raw client (2.166s) and packetspool (1.332s). Separate scoped
review finds no actionable custody or locking defect. No schema, signing-input,
dependency or manual content changes are introduced. CUDA and privileged live
capture remain not-run.

Checklist accounting is now 278 checked and 108 open. The broad phase-8 tasks
remain open; the
[HC-26 raw ownership ledger](../research/hunter-completeness-coverage.md#hc-26-raw-owner)
records this bounded increment.


### Hunter raw destination startup and production integration

- [x] Recover a raw destination owner before native construction; preserve explicit startup intent and bind initial, finite-replacement and sealed-retry access callbacks to fresh proof and complete retained identity.
- [x] Defer blocked native and typed HTTP construction, activate them through bounded local setup after fresh enable, and verify the concrete capability catalog before producer or capture activation.
- [x] Gate source activation, restart, endpoint refresh, native observation and unassigned raw retention; cancel input without lifecycle-lock reentry when a same-owner signed denial closes production.
- [x] Qualify direct mTLS blocked startup, explicit enable versus omission/block, native capability mismatch, setup cancellation, synthetic signed denial and custody-preserving shutdown with deterministic regressions.

`Config.PacketDestinationAccess` distinguishes explicit intent from the omitted
default. Explicit block publishes before native allocation; explicit enable
captures one blocked startup state and full identity. The runtime now supplies
the connection access hooks and calls the nonce-bound RPC on initial readiness,
finite transport replacement and sealed retirement retry. Accepted proof can
clear only that captured target. A later block, identity rotation, default or
endpoint change cannot create another enable target. Unsupported peers preserve
ordinary delivery compatibility only when the attempt is not enabling the saved
block; bare statuses never supply authenticated rejection proof.

Blocked native pass configuration stores only its factory. The separate typed
HTTP constructor is deferred too. Following fresh enable, local bounded setup
constructs analysis, installs its matcher, validates finite EOF and confirms the
concrete catalog before installing a producer. Dormant registration derives its
configured selector catalog without generic RADIUS additions for a declared
native path. A narrower constructed path is a terminal configuration error, not
permission to renew registration or silently change selectors. Successful
deferred owners belong to the run; setup cancellation cannot publish a new
producer or readiness after capability validation. Reconnect reuses the owner.

Raw block publication checks complete identity and closes local production in
one spool critical section. It cancels input atomically without taking capture
lifecycle locks; the connection first cancels the exact payload pass. Receiving
activation checks the same gate, including restart and endpoint exclusion
refresh. Refused records cannot advance native observation or enter packet
analysis. The sink refuses unassigned blocked work without allocating a raw
sequence, inventing exact loss or marking an ordinary refusal as a storage fault.
Failed access publication stops the run while preserving the local latch; stale
callbacks cannot cancel or fault a successor. Status observes blocked input as
inactive without changing retained capture identity or mutating health.

Direct actual processor mTLS tests verify dormant startup before receiver
availability, a single native activation after fresh explicit enable, unchanged
full identity and no activation for omitted or explicit-blocked intent. They
also verify disconnected expiry and typed HTTP constructor deferral. A concrete
native catalog mismatch fails without a producer or source. A separate synthetic
mTLS peer signs a nonce-bound denial to verify source cancellation/join, live
control retry, refused native work and exact custody after store reopen. This
fixture does not claim that the actual processor has a denial permission source.

Public raw command presence resolution and operator/manual documentation remain
open, as does full hunter–relay–authority lifecycle qualification. The receiver
still issues grants only; signed-denial issuance needs an independently
authenticated origin permission or revocation source. Administrative purge,
physical event capture-epoch wire projection and the broad phase-8 tasks remain
open. No raw re-enable flag is exposed in this increment.

Final-source `make test` passes all-tag integration and dedicated LI suites.
Supported non-CUDA `make build-matrix verify-no-li` passes compilation, vet and
LI exclusion. All hunter packages, packetspool and hunt pass `all,li` races
(hunter 38.274s, connection 3.682s, hunt 5.891s). Focused direct/synthetic mTLS
races pass three repetitions (2.530s), and deterministic setup-cancellation,
HTTP lifetime, source admission and storage publication regressions pass.
Separate scoped review finds no remaining actionable issue. No schema,
signing-input, dependency or manual content changes are introduced. CUDA and
privileged live capture remain not-run.

The [runtime coverage ledger](../research/hunter-completeness-coverage.md#hc-26-raw-startup)
records exact source and test evidence. Checklist accounting is now 282 checked
and 108 open.


### Destination controls and relayed startup qualification

Raw hunter access is now exposed as inherited `--destination-access`, exact
`LIPPYCAT_HUNTER_DESTINATION_ACCESS` and selected-file
`hunter.destination_access`, followed by the implicit `enabled` default.
Strict values and explicit presence reach every hunter protocol through its
owned common configuration. Ineffective settings fail before debug listeners,
stores or capture. Event controls keep their separate names and destination.

The access resolver snapshots parsed mode and presence together for the four
supported raw/event keys at selected-file load. This fixes a merged-Viper edge
where a later programmatic override could replace a configured block while
borrowing its explicit presence. Absent and invalid states are recorded too;
no raw rejected values or credentials are retained. Changed flags and exact
environment variables still override lower invalid file values. Successful
reload replaces the snapshot; replacing the file on disk alone does not.
Direct `ReadConfig` callers retain their documented merged-value compatibility;
programmatic owners can provide an explicit typed intent directly.

Actual mTLS hunter–relay–authority qualification verifies fresh explicit enable,
single native/matcher activation and central signed settlement of pre-existing
custody. A distinct CA-valid relay cannot substitute its own signing key or a
valid earlier challenge response. Unsigned permission/authentication errors,
unsupported RPC, malformed proof and replaced origin registration leave the
exact saved block, identity, sequence and retained bytes unchanged. Negative
cases wait for a subsequent fresh client attempt before shutdown, so cancellation
cannot mask incorrect acceptance; the authority accepts no custody. Omission
also preserves the block after a real grant. These tests add no production
permission or revocation policy; the current processor still issues grants only.

The operator references and English, German and Catalan manual now describe the
raw control, its prerequisites and compatibility, retention during a block,
independent store ownership and supported upgrade/downgrade boundaries. Both
catalogs translate every current message; all editions build and affected
rendered text and anchors were verified. Administrative purge and broader
failover/retirement/denial lifecycle qualification remain open.

Focused full cmdutil and all/hunter command race suites pass (1.179s,
5.400s/5.283s). Actual relay qualification plus origin/delegation ownership
regressions pass race three times (3.971s). Full raw/event store race suites pass
three times (1.940s/6.504s). Separate configuration review finds no actionable
issue after the selected-source fix. No wire schema, signature input or
dependency changes are introduced.

Final-source `make test` passes all-tag integration and the dedicated LI suite.
Supported non-CUDA `make build-matrix verify-no-li` passes compilation, vet and
LI exclusion. Full affected `all,li` races pass cmdutil, hunt/process/tap,
all hunter packages, processor/upstream and packetspool (hunter 41.254s,
processor 193.801s). Configuration and re-enable scope reviews find no remaining
actionable issue. CUDA and privileged live capture remain not-run.

The [controls and relay coverage ledger](../research/hunter-completeness-coverage.md#hc-26-controls-relay)
records current source and test evidence. Three original phase-8 rows are now
complete; checklist accounting is 285 checked and 105 open.


### Offline administrative purge

`lc rm packet-spool` and `lc rm event-spool` now open existing stores under
exclusive offline ownership. `--upstream-root` covers the complete processor/tap
event root, acquiring every child before blocking or purging. Missing,
uninitialized, foreign, ambiguous or actively owned stores are refused; the
commands do not provision or migrate a store. Original destination binding,
protection, keys and configured resource bounds remain required.

Raw and bound event purge compare the complete owner, saved access state and
assigned frontier before mutation. They close admission and commit a fresh
operator block with exact normalized omission coverage before deleting payload.
An empty purge still fences delayed enable callbacks. Existing confirmations,
receipt authority, highwaters and producer identities remain intact. Capacity or
accounting overflow preserves payload. Uncertain publication deletes nothing;
committed cleanup failures retain exact loss and can be recovered without
counting it again. Event administration anchors writes to the owned directory
and refuses replacement, symlinks, hardlinks and foreign ownership before writes.

An upstream root commits its new block before independent child transactions.
Cancellation or partial failure preserves that block, completed child losses and
unpurged custody for retry. This provides no cross-directory atomicity claim.
A real mTLS raw restart test settles the purge loss through a signed receiver
receipt while capture and native processing remain dormant. No purge operation
enables delivery, acknowledges receiver custody or securely erases media.

The original purge row and its block/control/purge verification row are complete.
The latter also uses existing raw/event restart, admitted receipt, untrusted
proof and verified-stream rejection regressions. The separate endpoint-failover
and production-stop requirements remain open, as do an independently authorized
denial issuer and the event physical-capture-epoch wire projection. No wire,
signing format or dependency changes are introduced.

Final-source `make test` passes all-tag integration and dedicated LI suites.
Supported non-CUDA `make build-matrix verify-no-li` passes compilation, vet and
LI exclusion. Full affected `all,li` races pass cmd/rm, all hunter packages,
packetspool and processor/upstream (hunter 41.638s, upstream 11.935s). CLI-tag
command and full raw/event spool races pass three repetitions. Separate command,
storage and verification-scope reviews find no remaining actionable issue.
Manual checks, all three edition builds and rendered command/default/link checks
pass. CUDA and privileged live capture remain not-run.

The [purge coverage ledger](../research/hunter-completeness-coverage.md#hc-26-purge)
records source and verification evidence. Checklist accounting is now 287 checked
and 103 open.


### Destination failover and restart qualification

Actual raw and event lifetimes now qualify the original phase-8 production-stop
and failover recovery rows. These are integration tests of existing admission,
identity and custody behavior; no runtime, wire or dependency changes are needed.
The earlier command/producer/connection wiring follow-up is also complete.
Checklist accounting is now 290 checked and 100 open.

Raw tests run `Hunter.Start` against one real mTLS processor/custody store through
two TCP fault routes. A saved block survives preferred-route failure and a real
backup grant with omitted intent. After joined shutdown and exact custody reopen,
fresh explicit enable replays the seed through signed receipt processing. A
healthy backup remains sticky; later active-route failure preserves the same
native owner, matcher, reliable producer and physical capture lifetime. Native
forwarding carries actual immutable selection proof. A new owner-qualified block
closes capture admission; a fresh grant cannot reuse consumed startup enable.
A consumer drain proves rejected input does not invoke native processing or
allocate a fourth sequence. Reopened sender state and receiver PCAP prove exact
three-packet bytes, timestamps, order and final custody frontier.

Hunter event tests use real capture queues, analysis, reliable processors and
receiver WALs. A withheld actual ACK retains original custody before blocking.
Endpoint failover preserves physical capture identity; omitted restart preserves
policy, delivery session, exact batches and block while starting a new local
physical epoch. Consumer drain and dispatcher flush prove blocked packets cannot
allocate event/batch identities. Fresh explicit enable replays original wire
identity/time, and a real ACK drains it. A later block survives a completed
accepted Open on reconnect.

The processor/tap upstream mirror uses actual mTLS management/Open/receipts,
explicit relay-origin delegation and a real callback processor. A controlled
accepted-stream retirement followed by another same-producer Open proves that
omitted startup intent was actually processed before checking the saved block.
A blocked assigned omission receives a real independent loss receipt while its
pure-loss carrier and ordinary custody frontier remain retained. This receipt
cannot cumulatively acknowledge unsent payload. Full child policy, source,
session and exact ranges survive joined close/reopen.

Unrelated raw source/destination/receipt-scope and event destination/authority-pin
changes are refused through `New` or `Start` as appropriate. Omitted, explicit
enabled and explicit blocked intent preserve every retained filename, mode and
byte. A cleanup-eligible event artifact survives foreign attempts and is collected
only when the original binding reopens; refusal releases exclusive ownership.

Focused raw ordinary/LI races pass three repetitions (2.001s/2.101s). Combined
hunter/upstream event races pass three repetitions (1.574s/15.763s), and recovery
refusal races pass three repetitions (1.317s). Independent review corrected random
generation ordering and a callback-completion barrier in the fixtures; no
remaining actionable issue is found.

Final-source `make test` passes all-tag integration and dedicated LI suites.
Supported non-CUDA `make build-matrix verify-no-li` passes compilation, vet and
LI exclusion. Full affected `all,li` races pass every hunter package,
packetspool and processor/upstream (upstream 16.138s). The final sources are
formatted and scoped reviews have no remaining actionable finding.

The [lifecycle coverage ledger](../research/hunter-completeness-coverage.md#hc-26-lifecycle)
records source, qualification and limits. General event physical capture-epoch
serialization, the binding/fingerprint row and an independently authorized raw
denial issuer remain open. Generated capture devices and TCP fault routes do not
qualify NIC/CUDA operation, independent raw receiver stores or global exactly-once
event analysis. No manual content changes are introduced.

## Execution update — standalone mail ownership and pre-use TCP expiry

Standalone SMTP/IMAP/POP3 factories now share explicit session and byte ownership
across directions, and multiprotocol capture shares a single budget across
protocols. Queue/range backing, parser state, literals, metadata and opt-in previews
reserve before allocation and remain charged through external callbacks and EOF.
Admission refuses the affected generation without evicting another session;
refusing the reverse worker now also fences incomplete bidirectional analysis.
Strict reader settings resolve before capture/output setup, and joined shutdown
reports fixed, saturating analysis-refusal diagnostics.

Standalone assembly now separates source/epoch/file/interface/encapsulation/policy
identity and retains only fixed-size clock context. Each replay pass recovers
monotonic observation progress from explicitly known immutable physical provenance
when the legacy cursor omits its availability flag. Unknown input before the first
known time is excluded from analysis with a summary count; raw output remains
independent. Existing repeated replay tests preserve exact packet bytes and capture
timestamps.

Event TCP parser generations expire before record reuse at inclusive idle
deadlines, including queued pages and retained closed utility streams. Backward
records cannot revive expired SMTP DATA authority. The implementation preserves
non-TCP whole-batch summaries and existing batch/idle connection-summary expiry.
The analysis revision advances to `network-observations-v7`; recovery preserves
and refuses previous-revision pending events while permitting drained rotation.
No event schema or wire format changes are introduced.

The [reader ownership follow-up](../research/hunter-completeness-coverage.md#hc-19-reader-bounds)
and [TCP expiry follow-up](../research/hunter-completeness-coverage.md#hc-20-tcp-idle)
record source, tests and remaining boundaries. Native page-count limits, dormant
tracker APIs and every downstream consumer remain separate; the broad mail
ownership and command/event integration rows stay open.

Focused ownership, clock and inclusive-deadline races pass three repetitions.
Existing actual protocol replay races pass in ordinary and LI builds with exact
bytes/timestamps. Full `all,li` races pass email (1.423s), sniff (2.750s), event
analysis (8.288s) and hunter (49.392s); capture, reassembly, pipeline and eventconfig
LI races also pass. The new fingerprint and previous-revision recovery races pass.

Final-source `make test` passes the all-tag suite, integration (131.374s) and the
dedicated LI suite. `make build-matrix verify-no-li` passes supported non-CUDA
compilation, vet and implementation exclusion. `make manual-check manual` passes
English, German and Catalan with all 6,632 current messages translated. The existing
gettext/mdBook version warning remains nonfatal. Independent reviews found and
corrected reverse-worker/parser fencing, a malformed configuration ancestor hidden
by other environment overrides, the non-TCP summary regression and legacy replay
clock availability; no concrete review findings remain. These checks do not
qualify live NIC/CUDA hardware or every protocol/output/restart combination.

## Execution update — validated per-record observation expiry

The event runtime now retires connection summaries, TCP parsers and protocol
association/evidence owners before each valid record can refresh them. Transported
batches, native packets and envelopes use the same boundary. Flow facts and
identity normalization must validate before packet-derived high-water progress
can retire another owner. Explicit trusted source-progress APIs remain separate.
The existing batch sweeps and maintenance interval remain in place.

A valid backward record retains its physical event timestamp and may be accounted
as a new bounded observation, but cannot merge into a retired connection summary,
reuse expired DHCP/NTP correlation or combine old bilateral inventory evidence.
Identity retention observes the selected expiry frontier, including watcher
progress. Capture ordering advances only on actual capture progress; watcher
expiry cannot relabel delayed ordered input. Existing identity-cache scope and
its independently configured TTL are unchanged.

DNS tunneling observations outside their configured evidence window cannot
recreate state or notices, evict fresh domains, or modify source/debounce evidence.
Stateless entropy remains available; explicit stale decisions carry no invented
packet/event loss. The detector retains its configured strict or inclusive age
boundary. Actual DNS observations remain visible independently of notice refusal.

Analysis revision `network-observations-v8` distinguishes the changed output.
Pending v7 records retain their original policy and bytes and require their original
version to drain; settled storage can rotate. No wire or event schema changes are
introduced. The [per-record expiry follow-up](../research/hunter-completeness-coverage.md#hc-15-record-expiry)
records source and qualification. The broader all-owner replay boundary stays open,
as do scoped UID identity and alignment of UID and connection-generation lifetimes.
Pre-use sweeps walk existing bounded owners; this change introduces no throughput,
CPU/RSS or soak acceptance target and makes no claim of unchanged hot-path cost.

Focused clock/connection regressions and actual DNS notice regressions pass ordinary
races three repetitions. DHCP/NTP/inventory regressions pass ordinary and LI races.
Full event-analysis ordinary and LI races pass (7.552s/7.588s); final affected LI
races pass DNS (2.955s), event analysis (8.664s), hunter (45.447s) and processor
(184.010s). The v7 pending-policy preservation/refusal and drained v8 rotation
regressions pass, as do full all-tag tests including integration (127.006s) and the
dedicated LI suite.

`make build-matrix verify-no-li` passes supported non-CUDA builds, vet and LI
exclusion. `make manual-check manual` passes English, German and Catalan with all
6,633 current messages translated; the existing gettext/mdBook version warning is
nonfatal. Independent review found no remaining concrete source issue. No live NIC,
CUDA or complete all-protocol/output/restart matrix qualification is claimed.


## Execution update — source-scoped event flow UIDs

Event identity lookup now uses a private fixed-size digest of the canonical
observed-source namespace. Supplied producer/session/epoch, physical source/file
identities, known-zero facts, IP version and ordered encapsulation remain
distinct. Explicit mirror domains retain their existing interface equivalence;
physical event provenance and connection-summary keys are preserved. Community
ID continues to identify the normalized tuple independently of observation source.

Legacy cache callers retain a separate namespace. All sources share the configured
capacity and LRU; selected-domain expiry and identity TTL remain unchanged. EOF
continues to flush summaries while retaining cached identities, explicit domain
closure retires only its own identities, and runtime reset creates fresh state.
Invalid source identifiers retain stateless metadata and Community ID without
looking up or admitting a cached UID. Their existing clock behavior is unchanged.

Explicit producer-session fallbacks now survive native envelopes and processor
ordinary, duplicate-ledger, native and prepared event entrypoints. Captured scope
and caller overrides retain authority; missing sessions are not manufactured.
Retained fallback text is validated, owned and charged to native analysis limits.
No wire or event schema changes are introduced. Analysis revision
`network-observations-v9` distinguishes the changed output and requires pending
v8 records to drain under their original profile before storage rotation.

The [source UID follow-up](../research/hunter-completeness-coverage.md#hc-20-source-uids)
records the bounded claim and remaining gaps. Alignment of UID/cache and
connection-generation lifetimes remains open, as do the broad all-owner source
propagation and cross-scope verification rows. Additional raw domain and stripped
tunnel-prefix imports are not claimed by these supplied-scope fixtures.

Focused UID/ICMP races pass three repetitions, and full event-analysis races pass
ordinary (9.114s) and LI (9.400s). Final affected LI races pass flowid, eventconfig,
hunter (40.101s) and processor (154.535s). Explicit session propagation and v8
pending-policy/data preservation, refusal and drained rotation also pass focused
LI races. The pre-fix runtime reproduces cross-source UID reuse. Full-suite
verification caught an initial EOF lifetime regression; it was corrected while
preserving the unchanged ICMP identity fixture. Independent final review found
no remaining concrete source finding.

`make test` passes all-tag tests, integration (119.911s) and dedicated LI suites.
`make build-matrix verify-no-li` passes supported non-CUDA builds, vet and LI
exclusion. `make manual-check manual` passes English, German and Catalan with
6,634 current messages translated; the existing gettext/mdBook version warning
is nonfatal. No live NIC/CUDA or complete protocol/output/restart matrix is
qualified. No throughput, latency, CPU/RSS or soak acceptance gate is introduced.


## Execution update — explicitly known packet observation domains

Common event ingress now imports per-packet scalar observation domains when
explicitly known and unavailable in immutable supplied scope. Other scope facts
remain intact, and an existing supplied domain wins. Known zero and unavailable
domains remain distinct. The existing canonical projection applies the same
source isolation and explicit mirror-equivalence policy to ordinary transported
captures, including native adapter round trips. Native API admission remains
unchanged.

This closes the scalar-domain import limit recorded in the preceding UID
increment. No wire/event schema, authorization or selection policy changes are
introduced. Revision `network-observations-v10` requires pending v9 data to
drain under its original profile before rotation. The
[domain import follow-up](../research/hunter-completeness-coverage.md#hc-20-domain-import)
records evidence and the remaining all-owner scope and UID-lifetime boundaries.

Focused import regressions pass races three repetitions; full event-analysis
races pass ordinary (10.262s) and LI (8.583s). Tests reproduce pre-fix false NTP
association, UID collapse and split TLS prefix reuse across domains, while
preserving same-domain/mirror controls, immutable facts and the native API's
gRPC rejection. Pending v9 preservation/refusal and drained v10 rotation pass
focused LI recovery races. Independent review found no remaining concrete issue.

`make test` passes all-tag tests, integration (118.793s) and dedicated LI suites.
Supported non-CUDA builds, vet and LI exclusion pass through
`make build-matrix verify-no-li`. All manual editions pass checks/build with
6,635 current messages translated; the existing gettext/mdBook version warning
is nonfatal. No new performance gate or live NIC/CUDA qualification is introduced.


## Execution update — active flow identity ownership

Active connection summaries now retain a canonical observed-source identity
independently of the evictable reuse cache. Explicit opt-in tracker observations
carry a fixed-size scope digest; separate physical mirror summaries share a
reference-counted identity group. Group cardinality stays within the configured
connection cap, and every expiry, capacity eviction and close releases its
reference. Legacy tracker calls and service lookup keep their previous namespace.
Scoped service/proof access additionally checks the current UID and Community ID.

Native TCP generations retain the resolved ingress identity through completion,
including close-delimited HTTP, both stream directions and SSH EOF. Immutable
completion identity survives removal from the active map. Its text and descriptors
are charged to existing native/context retention, and completion releases them
after callbacks. No extra native registry or pinned cache entry is introduced.

Ingress resolves an active connection owner, then an applicable native owner,
then the existing scoped cache. Metadata-only compatibility observations may
reuse an exact native tuple label, including accepted IPv4-mapped spelling,
without supplying framing/selection authority. Actual TCP packets use exact
endpoints and the assembler's existing generation classifier; a new SYN cannot
borrow an obsolete parser's identity. Generation snapshots never admit, refresh
or retire streams. Matching retransmissions and late handshakes retain their
existing classification.

Completed products retain the originating generation's UID even during
replacement. Once a new SYN supersedes a native owner, its completion cannot
update current connection service/inventory state, including when the reuse cache
gives the successor the same UID. Existing summary/cache lifetime policy stays
independent of TCP replacement; this does not require a fresh UID per generation.
After all owners retire, configured cache TTL/LRU again governs reuse. Legacy
EOF still retains cache identity, and explicit domain closure/reset keep their
existing ownership. No physical timestamps or observation clocks are rewritten.

The [active UID follow-up](../research/hunter-completeness-coverage.md#hc-20-active-uids)
records source and evidence. Revision `network-observations-v11` distinguishes
the changed output; pending v10 data requires its original profile to drain
before rotation. No wire/event schema or dependency changes are introduced.
The broad source/identity propagation rows remain open for other owners.

Baseline overlays reproduce cache/expiry/mirror UID drift, HTTP/SSH EOF identity
drift, and metadata-only or actual IPv6-mapped address lookup misses. A separate
pre-guard baseline reproduces a completed old HTTP generation relabeling a new
SYN summary with the same cached UID. EOF/retransmission controls remain valid.
Focused connection/generation and final parser races pass three repetitions.
Full final event-analysis races pass ordinary (10.526s) and LI (10.015s).

Final affected LI races pass conntrack (1.158s), native reassembly (1.587s),
capture (26.571s), flowid, eventconfig, hunter (40.262s) and processor (158.440s).
The hunter suite verifies pending v10 preservation/refusal and drained v11
rotation. `make test` passes all-tag tests, integration (124.235s) and dedicated LI
suites. Supported non-CUDA builds, vet and LI exclusion pass through
`make build-matrix verify-no-li`. Every manual edition passes checks/build with
6,636 current messages translated; the existing gettext/mdBook warning is
nonfatal. Independent final review found no remaining concrete issue. No live
NIC/CUDA, performance target or complete protocol/output/restart matrix is
qualified.

## Execution update — checked event paths and cooked-file detector isolation

Event analysis now retains a checked VLAN/tunnel path independently of immutable
observation scope. Exact namespace encoding includes both axes, so actual stripped
VXLAN or ESP context cannot disappear when the inner tuple reaches UID,
connection, native TCP or association owners. Source equality and retained-context
accounting include the private path; configured aggregate limits remain shared.
Original-plus-recipe replay reconstructs the path through the existing bounded
transform owner instead of copying an original solely to recover its scope.
Native dedicated-profile decoding also retains stripped-path stamps when no
original is retained, through an immutable ancillary snapshot that never starts
an application decoder or creates another metadata backing array.

Detector file namespaces now qualify the existing file stream key with an
explicitly supplied physical capture-host interface index. Known zero differs
from unknown. The real cooked SLL2 header supplies this index; PCAPNG
interface-description identity and display names remain separate. The global
file stream/correlation helpers, live namespaces, clock and resource limits are
unchanged. Classification, cached results and SIP endpoint-pair promotion cannot
cross these physical file interfaces.

The [checked-path follow-up](../research/hunter-completeness-coverage.md#hc-20-checked-paths)
records source and qualification. Analysis revision `network-observations-v12`
preserves/refuses pending v11 data under its old profile and permits drained
rotation. No wire/event schema, signing input, retained storage format,
dependency or product default changes are introduced. The broader source
propagation and full isolation-matrix tasks remain open.

A separate read-only audit identified the next source-propagation gap: native DNS
completed-message callbacks in hunter and tap still call tunneling analysis
without the message's validated source namespace, sharing same-domain evidence
across capture sources. This remains covered by the open all-owner identity task;
no DNS analysis or selection change is included in this increment.

Baseline verification reproduces cross-tunnel TLS completion across VXLAN and
ESP through each ingress, cross-VNI NTP association, and SLL2 cross-index
classification inheritance through actual file capture and hunter selection.
Positive controls retain same-path and same-interface behavior. Separate
stamp-only tests reproduce the dedicated/native metadata-transfer omission;
general and direct controls pass. The final fix preserves lazy-decoder admission
and existing contradictory-carrier refusal.

Focused final stamp-path races pass three repetitions. Full event-analysis races
pass ordinary (12.366s) and LI (10.343s), with full pipeline races passing as well.
Detector/hunter ordinary races pass (2.204s and 40.097s). Final affected LI races
pass pipeline, capture adapters, gRPC adapters, PCAP sink, capture, eventconfig,
hunter (41.503s) and processor (177.403s). Independent source review closes the
original/effective contradiction, unavailable representation and decoder-free
stamp-transfer findings with no remaining concrete supported-path issue.

`make build-matrix verify-no-li` passes supported non-CUDA builds, vet and LI
implementation exclusion. Every manual edition passes checks/build with 6,637
current messages translated; the existing gettext/mdBook version warning is
nonfatal. No live NIC/CUDA, performance target, fragment-contributor identity or
complete protocol/output/restart matrix qualification is claimed.

The final serialized `make test` passes all-tag tests, integration and dedicated
LI suites. A prior concurrent verification run encountered a transient busy
local integration port; the complete rerun passed after the other network test
processes had ended. No unrelated source changes were required.

## Execution update — DNS tunneling evidence source isolation

Completed DNS packet messages now retain their validated physical observation
scope and separate checked path through UDP admission and native TCP completion.
Hunter and tap feed this context to the shared analyzer. Evidence keys preserve
physical source facts without capture-policy generation, so independent sources
cannot influence same-domain query counts or scores while repeated messages from
one source continue to accumulate evidence. Framing and selecting policy
lifetimes retain their existing namespaces and authority.

Unavailable native context supplies stateless entropy without seeding global
legacy evidence. Generic packet-only analysis uses supplied captured source/path
facts; wholly unstamped legacy calls and the metadata-only analyzer API retain
their compatibility behavior. Queued completion frames account retained scope
text through the existing shared ledger. One configured detector continues to
bound all sources; no per-source budget or cleanup owner is introduced.

The [DNS evidence follow-up](../research/hunter-completeness-coverage.md#hc-20-dns-evidence)
records implementation and qualification. This changes packet enrichment only.
Canonical DNS metadata is reconstructed independently, and canonical notices use
the event runtime's own scoped detector. No canonical analysis revision, stored
event policy, wire/signing input, retained-storage format, resource default or
dependency changes are introduced. Broader all-owner propagation remains open.

Read-only follow-up audits leave concrete work under the open source-propagation
and correlation tasks: native mail session/assembler keys omit separately checked
tunnel prefixes; RADIUS hunter/tap association ingress passes only interface text;
and the DNS TUI view still invents RTT by matching a transaction ID without
source or question proof. These are independent of the packet tunneling-evidence
fix and remain unimplemented in this increment.

Final `make test` passes all-tag tests, integration (123.323s) and dedicated LI
suites. Affected LI race tests pass DNS, capture, hunter, tap and local source;
focused hunter/tap races pass three repetitions in ordinary and LI builds.
`make build-matrix verify-no-li` passes supported non-CUDA builds, vet and LI
implementation exclusion. Manual checks and every EN/DE/CA edition build pass,
with all 6,638 current messages translated; the existing gettext/mdBook version
warning remains nonfatal. Tests use an overlay of the committed event API to
preserve unrelated local protobuf drafts. No live NIC/CUDA, performance target
or complete protocol/output/restart matrix qualification is claimed.

## Execution update — Native mail and RADIUS source isolation and proven DNS RTT

Compatibility decision before publication: native RADIUS associations feed
canonical events, so correcting their source/path namespace requires analysis
revision `network-observations-v13`. The effective policy fingerprint changes for
every event profile. Existing pending v12 and older event records remain owned
by their exact original profile and are preserved/refused under v13; drain them
with their original binary/profile before rotating a drained store. No wire,
signing-input or retained-storage format change is introduced. Native mail
namespace changes affect local framing and selection, and the DNS view change
affects display aggregation; neither grants additional authority or changes an
external schema. All existing authorization, expiry and resource limits remain
in force.

Native mail now keys session, assembler, generation and failed-state ownership
by immutable physical source facts and a separate checked path, with exact
original/view consistency and supplied-carrier contradiction refusal. One
existing aggregate reservation accounts identity text; queued native contexts
share the session-owned immutable key. Retained originals and policy generations
preserve their previous selection and expiry ownership.

RADIUS capture ingress and prepared imported-file owners now use a private,
fixed-size source/path association namespace inside the existing correlator
limits. Public source labels and capture-origin authority remain unchanged.
Prepared files reconstruct the path from validated originals and recipes before
advancing owner clocks. Canonical event projection observes the corrected
request association, which supplies the reason for revision v13.

DNS display RTT now requires source-marked correlation. Same-ID, same-time or
response-first display order cannot invent an association; uncorrelated
responses remain counted while only correlated samples supply the mean. The
sample counter belongs to the existing domain entry, and the pending/orphan
maps are removed.

The [native association follow-up](../research/hunter-completeness-coverage.md#hc-20-native-associations)
records source, regression paths and remaining scope. The broad all-owner
identity propagation and full source/output/restart matrix remain open.

A bounded read-only mail-row audit leaves both broader mail-limit/integration
rows open. Native mail and canonical SMTP already expire before reuse, but the
general live email reader uses periodic native reassembly cleanup without a
pre-use live idle check. A pending SMTP DATA, POP3 RETR or IMAP literal can be
refreshed by a continuation after its configured idle deadline but before the
next cleanup tick. The next correction belongs to the shared live reassembly
owner; no change or complete qualification of that path is claimed here.

Final affected LI race suites pass capture (25.264s), email (1.416s), RADIUS,
hunter forwarding (7.857s), local source (3.280s), processor (174.560s), event
analysis, event configuration, event spool, TUI (104.196s), components, hunter
(39.712s) and tap (14.157s). Focused native mail, RADIUS ingress/prepared replay
and display regressions also pass ordinary races. The final ordinary email race
passes (1.410s), including the file-interface availability correction; focused
final mail and RADIUS availability races pass three repetitions. Exact
original-plus-recipe RADIUS paths pass with or without a redundant stamp;
representative inputs without checked paths remain direct-only. No unsourced
performance gate is added.

The final `make build-matrix verify-no-li` passes supported non-CUDA builds, vet
and LI implementation exclusion. Manual checks and every English, German and
Catalan edition build pass with all 6,641 current messages translated. The
existing gettext/mdBook version warning remains nonfatal. Qualification uses
committed event API overlays to preserve unrelated local protobuf drafts.

File-interface availability is preserved through the native key helpers as well:
scalar zero for classic PCAP or missing file context remains unavailable, while
a typed known interface zero or explicit PCAPNG context remains known. A supplied
nonzero scalar can fill missing identity. Mail retains its existing authoritative
typed-scope precedence; RADIUS refuses conflicting known scalar/context claims.
Regressions reproduce the former unknown/known-zero alias and cover classic,
PCAPNG zero/nonzero and fallback consistency cases under the race detector.

Final serialized `make test` passes all-tag package tests, integration (124.367s)
and dedicated LI suites on the corrected snapshot. No source or test edits
occurred during final qualification. The three bounded source/correlation tasks
are checked off; broader mail expiry and all-owner propagation remain open.

## Execution update — Pre-use live mail expiry

The shared live reassembly owner now retires idle state at the inclusive deadline
before a packet can refresh or complete it. The existing selected-shard mutex
orders retirement and feed; periodic maintenance shares that shard's monotonic
observation frontier. Native connection and queued-page retention use the live
observation clock while callbacks, original capture timestamps and generation
freshness preserve their existing authority. Replay retains capture-time aging.

Real standalone SMTP DATA, POP3 RETR and IMAP literal regressions reproduce the
former late completion with maintenance ticks withheld. Just-before controls
still complete; exact-deadline and later continuations cannot finish stale state.
Raw PCAP bytes/timestamps remain exact and terminal readers release all session
and retained-byte ownership.

The [mail integration follow-up](../research/hunter-completeness-coverage.md#hc-21-live-mail-expiry)
traces the two broad mail rows to existing native, standalone and canonical SMTP
limits, contributor/content ownership, explicit refusal and stale cleanup. The
unsupported POP3/IMAP canonical event modes retain their existing rejection.
Broader producer-wide accounting and full source/output/restart coverage remain
open. Analysis revision stays `network-observations-v13`: canonical event owners
already enforce pre-use expiry, and replay interpretation is unchanged.

The LI emission fixture now waits for the sender's existing queue-accounting
completion observable after receiving expected MDF products. Receipt can precede
post-write accounting; it is not that accounting barrier. All content,
authorization, sequence, encoded-count and forbidden-product assertions remain
intact. No production delivery behavior changes.

The standalone mail fixture uses command-supported protocol and body-capture
settings: SMTP and POP3 preview capture may be enabled, while IMAP literal
framing is tested without unsupported body previews. Its before/deadline/after
controls and raw-output/resource-release assertions remain unchanged.

Affected LI race checks pass native reassembly, capture, pipeline, email, HTTP,
VoIP, TUI, hunter, tap, event analysis and processor subpackages. Supported build
matrix, vet and LI exclusion checks pass on the unchanged production snapshot.
Manual checks and all English, German and Catalan editions pass with all 6,642
current messages translated. Committed event API overlays preserve unrelated
local protobuf drafts during qualification.

The complete processor LI race suite passes (153.617s), and the changed LI test
passes thirty focused race repetitions. The final command-supported mail fixture
passes all nine cases with ordinary races repeated three times and in the LI
build. Against committed pre-fix reassembly sources, the same fixture reproduces
all six exact-deadline/late failures while retaining the three just-before
positive controls. No production or test source changes follow these results.

Final serialized `make test` passes all-tag package tests, integration (127.290s)
and dedicated LI suites. The two supported mail session/cleanup integration rows
are checked off, bringing the plan to 304 checked and 98 open items. Broader
producer-wide ownership, shutdown, telemetry and source/output/restart coverage
remain open. No production or test source changed during final qualification.

## Execution update — Fragment rejection reasons and local display

IPv4 and IPv6 snapshots now distinguish malformed input, overlap/header/terminal
conflicts, existing IPv6 invalidation barriers and each configured quota. Each
previously counted rejected attempt receives one primary reason according to the
existing check order. Rejection totals and reason counters saturate with a sticky
lower-bound marker; other counter units, admission decisions, error text, source
scopes, expiry and capacity rejection without eviction remain unchanged.

The existing shared capture session heartbeats publish the fixed reason
structure. Local Statistics now carries both IP families and separates rejected
attempts, datagram outcomes and retained gauges without adding rejections to raw
packet loss. IPv4 sums distinct capture-domain owners once; IPv6 samples its
shared pool once. Counter snapshots own their values and have no source labels.

The [fragment diagnostics follow-up](../research/hunter-completeness-coverage.md#hc-22-fragment-rejection-reasons)
records implementation and regressions. The broad parent row remains open:
ordered-reader capture still owns private fragment counters without a telemetry
callback or final snapshot publication. Remote hunter heartbeat/batch propagation
is also unfinished under the broader telemetry tasks. Optional eviction remains
unsupported, with incoming rejection as the existing policy; no new mode or
configuration surface is introduced.

Analysis revision remains `network-observations-v13`; this correction changes
local diagnostics, preserving canonical interpretation and retained/wire formats.

Affected LI races pass capture (31.418s), TUI (173.644s), components (131.826s),
hunter capture (6.266s), local source (3.758s), hunt (7.998s) and tap (19.234s).
Focused IPv4 and IPv6 reason/ordering regressions also pass repeated ordinary
races; IPv4 passes repeated LI races, and common saturation/telemetry and TUI
model/rendering checks pass under the race detector. Independent review finds
no change to admission policies, error text or existing counter units.

`make build-matrix verify-no-li` passes supported non-CUDA builds, vet and LI
implementation exclusion. Manual checks and all English, German and Catalan
editions pass with all 6,644 current messages translated; the existing
gettext/mdBook version warning remains nonfatal. Qualification uses committed
API overlays to preserve unrelated local event protobuf drafts. No live NIC,
CUDA, complete remote/ordered-source parity or performance qualification is
claimed.

Final serialized `make test` passes all-tag package tests, integration (128.656s)
and dedicated LI suites. No production or test source changed during final
qualification. The scoped local-diagnostics task is checked off: 305 plan items
are checked and 98 remain open, including ordered-reader diagnostic publication
in the fragment parent row.


## Execution update — Final offline fragment diagnostics

Physical source-order, timestamp-ordered, sorted and locator-preparation passes
publish one final detached IPv4/IPv6 summary, including failure or cancellation.
IPv4 accumulates each retired file reader once; IPv6 samples its shared pass pool
once. Final retained gauges are zero after cleanup, which does not count as idle
expiry. Header validation and failed source-order readiness emit no phantom pass;
genuine partial reads before later errors retain their observed outcomes.

The default operator log covers passes with reassembly work. Optional typed
observers also report an actual fragment-free scan. Replaying a prepared locator
index does not observe normalization again. Hunter completion tokens retain
historical values, tap ties publication to its actual activation epoch, and
watch-file preserves the summary through base/completed revisions and displays
it as final global input work. Remote heartbeat/batch propagation stays open in
the broader telemetry tasks.

The [ordered fragment follow-up](../research/hunter-completeness-coverage.md#hc-22-ordered-fragment-diagnostics)
records lifecycle semantics, integrations and verification. Existing attempt and
datagram units, primary reasons, rejection saturation and raw-loss separation
remain intact. Fragments forwarded without reconstruction do not increment
reassembly attempts; decode failures before admission remain source errors. Incoming rejection remains the
supported capacity policy, and optional eviction remains unsupported.

Analysis revision remains `network-observations-v13`. No canonical interpretation,
configured limit, custody, authorization, expiry, pacing, retained format,
dependency or performance acceptance gate changes.

Independent review finds no change to source error ordering, packet custody,
clock advancement or scope admission. Focused physical-reader contracts pass
ordinary and LI races repeated three times (1.183s and 1.152s). Isolated default
logging passes ordinary and LI races (6.198s and 6.163s). Actual consumer tests
pass normal, ordinary-race and LI-race builds.

The final affected LI race suites pass capture (27.876s), TUI (126.279s),
components (100.978s), hunter capture (6.408s), tap source (6.751s), sniff (3.855s),
hunt (9.676s) and tap (24.511s), including affected TUI subpackages. Supported
non-CUDA builds, vet, LI exclusion and every manual edition pass. Production and
test sources remain unchanged during final qualification.

Final serialized `make test` passes all-tag package tests, integration (128.227s)
and dedicated LI suites. The fragment configuration/diagnostics row is checked:
306 plan items are checked and 97 remain open. Optional eviction is not added;
reject-incoming remains the sole supported capacity policy. Broader remote
telemetry and fragment-contributor provenance remain open. No production or test
source changed during final qualification.


## Execution update — Remote fragment snapshot publication

Qualified IPv4/IPv6 snapshots now flow from actual hunter and tap capture owners
through heartbeat/virtual-hunter status, processor registration-owned storage,
status/topology, CLI JSON and remote Statistics/Nodes. The additive version-1
message preserves unavailable versus measured zero, actual capture epoch,
live versus retired offline mode, primary reasons and rejection-only saturation.
Snapshots replace prior values; they never add raw packet loss or flow control.

Live fragment-only observers run after activation, independently of kernel stats
and at final reader join before owner retirement. Offline final values retain
retired zero gauges, including scans that produce no packets. Capture replacement
changes the metric capture epoch while collector counters survive. Existing live
tap batch identity stays unchanged; tests compare telemetry with the actual
source packet scope. Stats-free heartbeat preservation, stats-bearing nil clearing
and stale-registration refusal keep their existing ownership rules.

The [remote fragment follow-up](../research/hunter-completeness-coverage.md#hc-22-remote-fragment-telemetry)
records producer/consumer integration, compatibility and tests. Historical packet
batches do not overwrite current fragment status; broader batch and metric
publication requirements remain open. Existing incoming rejection, expiry,
source custody, authorization and retained formats are unchanged. Analysis
revision remains `network-observations-v13`; no dependency or performance
acceptance gate is introduced.

Independent review finds no new owner/clock mutation, registration-fence change
or raw-loss addition. Focused producer and consumer contracts pass ordinary and
LI race repetitions. The actual authenticated heartbeat/status/topology/JSON and
virtual-tap tests pass three repetitions in each race build (1.217s and 1.243s).
Full capture/adapter LI races pass (30.512s and cached adapter result).
The final narrow Nodes layout tests pass repeated ordinary/LI races after the
footer-width correction.

Supported non-CUDA build partitions, vet and LI implementation exclusion pass.
Manual checks and all English, German and Catalan editions pass with all 6,645
current messages translated. The existing gettext/mdBook version warning is
nonfatal. Production and test sources are frozen for final qualification.

Full affected LI races pass hunter (45.341s), processor (168.966s), TUI
(113.991s), components (90.373s), source (4.017s), remote capture (3.306s), status
client (1.438s), hunt (8.775s), tap (22.967s), show and list, together with all
affected hunter/processor/TUI subpackages. No production or test source changes
follow these results.

Final serialized `make test` passes all-tag packages, integration (126.041s) and
dedicated LI suites. Management Go generation reproduces the committed candidate
exactly with the established toolchain. The scoped remote fragment publication
task is checked: 307 plan items are checked and 97 remain open. Broader batch,
source-counter, custody and general telemetry qualification remains open. No
production or test source changed during final qualification.
