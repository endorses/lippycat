# Hunter completeness coverage ledger

Source reviewed and last qualified: `1d007cb7` on `main` (2026-11-19).

This ledger maps all 32 findings in the [baseline
assessment](hunter-completeness-assessment.md) to committed implementation, focused
regression tests and remaining scope. HC identifiers are local references introduced
here; the baseline remains a historical review of
`e774552d59df33c6c09bf02fdb505c020214637e`. The [implementation
plan](../plans/hunter-completeness-implementation.md) records increment-level execution
evidence.

## Reading the results

Implemented means the bounded behavior described in that row exists at the reviewed
source revision. Partial means substantive behavior exists but the original finding has
remaining work. Neither label establishes every protocol, build, backend or deployment
combination. Unsupported behavior is stated explicitly; it has no passing qualification
result.

The focused test names below are source-verified regression pointers. They were not
individually rerun for this documentation review, so their per-scenario execution result
here is not-run, rather than passed. Package/suite results from the last implementation
increment are recorded separately below. A green suite does not turn an unexecuted
interoperability, crash, privilege or hardware scenario into a passed finding.

Uncommitted implementation drafts are excluded. In particular, this snapshot does not
include the destination-binding upgrade. Source, schema and storage references below
must be read at the pinned commit with git show; links show repository locations and may
advance as implementation continues.

## Executed qualification at this source revision

| Check | Observed result | Scope and limits |
| --- | --- | --- |
| Affected ordinary race suites | Passed | DHCP, NTP, event analysis, hunter and processor. |
| Affected LI race suites | Passed | Same affected packages with LI enabled. |
| Focused DHCP/NTP diagnostic lifecycle and runtime/native projection | Passed | Dedicated association-counter regressions; repeated runtime/native races. |
| `make test` | Passed | Required all-tag suite, including integration, and dedicated LI package suite. |
| `make build-matrix verify-no-li` | Passed | Supported non-CUDA build partitions and applicable vet/exclusion checks. |
| `make manual-check`; `make manual` | Passed | English, German and Catalan; all 6,522 current translation messages complete. Existing mdBook/gettext version warning did not prevent the build. |
| CUDA hardware/backend checks | Not-run | No configured CUDA qualification toolchain/hardware. |
| Privileged live NIC/backend matrix; arbitrary external peers | Not-run | Controlled/file-backed fixtures do not qualify these deployments. |
| Every finding’s full protocol/output/restart/ambiguity cross-product | Not-run | Focused regressions and broad suites establish only their exercised cases. |

These checks qualified the committed source through an overlay excluding unrelated
uncommitted drafts. This documentation increment runs only ledger integrity checks. It
introduces no schema, signing, storage, dependency or performance acceptance change.

## Source, schema and storage revisions

Git blob IDs identify the exact committed artifacts reviewed; they are not invented
protocol or storage version numbers. The ledger does not authorize migration or
downgrade. Existing negotiated versions, ownership checks and uncertainty handling
remain authoritative.

| Artifact | Committed path | Git blob at `1d007cb7` |
| --- | --- | --- |
| Raw packet/data schema | [api/proto/data.proto](../../api/proto/data.proto) | `a295e2105542a2668f5d54db1cb44d6000f79544` |
| Event schema | [api/proto/events/v1/events.proto](../../api/proto/events/v1/events.proto) | `6c6adf200d1fbf5aa250782483bdd644f180c18a` |
| Management/status schema | [api/proto/management.proto](../../api/proto/management.proto) | `98b5b945cf531bc09226cd4336684f7d4c4bbcbe` |
| Analysis profile implementation | [internal/pkg/eventanalysis/runtime.go](../../internal/pkg/eventanalysis/runtime.go) | `3ea5e098e2a73548a12b56635669109539990773` |
| Raw receipt signing | [internal/pkg/packetreceipt/receipt.go](../../internal/pkg/packetreceipt/receipt.go) | `49c2ba116675c324413a4682855603c8d4cd4377` |
| Policy signing | [internal/pkg/filterpolicy/signature.go](../../internal/pkg/filterpolicy/signature.go) | `7e329b464ce46965c496223e72925f604aaa94e0` |
| Selection signing profile | [internal/pkg/filterpolicy/selection.go](../../internal/pkg/filterpolicy/selection.go) | `03586ac4ed200650340fbd8f0a2bcc2e094d0a1c` |
| Event spool policy and format | [internal/pkg/hunter/eventspool/spool.go](../../internal/pkg/hunter/eventspool/spool.go) | `55aa70dffa03680a569d68bb9e67ad8c49d8bb6e` |
| Event journal/checkpoint recovery | [internal/pkg/hunter/eventspool/storage.go](../../internal/pkg/hunter/eventspool/storage.go) | `15fac92aa1125936e11fcd66f933676ef5a76411` |
| Raw spool persistence | [internal/pkg/packetspool/storage.go](../../internal/pkg/packetspool/storage.go) | `4957b7a1063a054ee7a2693915b565415734e5e0` |
| Event ingress WAL/checkpoints | [internal/pkg/processor/event_ingress.go](../../internal/pkg/processor/event_ingress.go) | `b7f4574f87e13533b0ea02e57ff3cd4515f34fc6` |

## Finding coverage

12 findings have an implemented bounded profile; 20 remain partial. This is a finding classification, not a percentage of total plan completion.

| Finding | State |
| --- | --- |
| [HC-01: File errors and aliases need deterministic handling](#hc-01) | Implemented |
| [HC-02: Validation and effective settings are incomplete](#hc-02) | Partial |
| [HC-03: Ordinary live startup can succeed without working capture](#hc-03) | Implemented |
| [HC-04: Project effective rules before building every matcher](#hc-04) | Implemented |
| [HC-05: Semantic equality does not establish an uninterrupted selection lifetime](#hc-05) | Partial |
| [HC-06: Revalidate after queues, immediately before publication](#hc-06) | Partial |
| [HC-07: Attribution loses independently matching IDs](#hc-07) | Partial |
| [HC-08: Pattern languages and normalized field views need one definition](#hc-08) | Partial |
| [HC-09: Capture-policy replacement is not uniformly transactional](#hc-09) | Implemented |
| [HC-10: Scope is narrower than the observations being combined](#hc-10) | Partial |
| [HC-11: Packet capacities do not enforce a retained-payload envelope](#hc-11) | Partial |
| [HC-12: SIP promotion needs explicit policy and clock control](#hc-12) | Implemented |
| [HC-13: IPv4 and IPv6 reconstruction need different amounts of work](#hc-13) | Partial |
| [HC-14: Detector and general TCP limits need consistent exhaustion behavior](#hc-14) | Partial |
| [HC-15: Link formats and offline hunter mode remain incomplete](#hc-15) | Partial |
| [HC-16: Stream reconstruction must precede field-based selection](#hc-16) | Partial |
| [HC-17: HTTP needs framing and command integration work](#hc-17) | Partial |
| [HC-18: TLS fingerprints must require complete, unambiguous input](#hc-18) | Implemented |
| [HC-19: Mail command modes and SMTP transactions need reconciliation](#hc-19) | Partial |
| [HC-20: SIP, media, SMS and general TCP need scope and ambiguity validation](#hc-20) | Partial |
| [HC-21: RADIUS, SSH and DNS notices exist; reconnect and boundary coverage remain](#hc-21) | Partial |
| [HC-22: Encapsulation loses the full observation chain](#hc-22) | Partial |
| [HC-23: Sender startup needs a policy and flow-control admission barrier](#hc-23) | Implemented |
| [HC-24: Control envelopes must be validated before any state mutation](#hc-24) | Implemented |
| [HC-25: SLOW must be a persistent admission state](#hc-25) | Implemented |
| [HC-26: Destination blocking is distinct from route failure](#hc-26) | Partial |
| [HC-27: Hunter client API-key authentication is missing](#hc-27) | Implemented |
| [HC-28: Normalize production guards and validate TLS early](#hc-28) | Implemented |
| [HC-29: Canonical signed-wire handling needs an explicit compatibility boundary](#hc-29) | Implemented |
| [HC-30: Shutdown must join every owner within one total budget](#hc-30) | Partial |
| [HC-31: Counter boundaries and availability need completion](#hc-31) | Partial |
| [HC-32: Resource sampling is partly complete; fault-aware health is not](#hc-32) | Partial |

<a id="hc-01"></a>

### HC-01 — File errors and aliases need deterministic handling

Implementation state: **implemented**. Selected-file loading uses the effective account
home, an exclusive explicit path or first-existing automatic path, fatal selected-file
errors and one byte snapshot before command effects. Declared hunter/shared aliases
merge complementary leaves and reject typed conflicts and incompatible object shapes.

Implementation: [internal/pkg/cmdutil/config_file.go](../../internal/pkg/cmdutil/config_file.go); [internal/pkg/cmdutil/config_aliases.go](../../internal/pkg/cmdutil/config_aliases.go); [cmd/root_hunter.go](../../cmd/root_hunter.go).

Focused regression pointers:

- [`TestSelectedConfigFailureDoesNotFallBack`](../../internal/pkg/cmdutil/config_file_test.go)

- [`TestInstallConfigLoaderStopsBeforeSideEffects`](../../internal/pkg/cmdutil/config_file_test.go)

- [`TestSelectedFileAliasFailureDoesNotPublishPartialConfiguration`](../../internal/pkg/cmdutil/config_aliases_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Implemented for the selected-file loader and declared
aliases. Arbitrary direct viper.ReadConfig callers do not acquire its snapshot/presence
contract. These named tests do not establish every root/build combination or every
supported codec.

<a id="hc-02"></a>

### HC-02 — Validation and effective settings are incomplete

Implementation state: **partial**. Common resource resolution uses exact environment
names, CLI/environment/file precedence, strict counts, explicit zero semantics and
checked duration/allocation/product arithmetic. Hunter construction rejects negative
BufferSize, SIPBufferSize, BatchSize and BatchQueueSize before allocation. A fixed
13-setting resource report exposes requested/effective values, units, scopes and
inactive/inapplicable states.

Implementation: [cmd/hunt/config.go](../../cmd/hunt/config.go); [cmd/hunt/resource_config.go](../../cmd/hunt/resource_config.go); [internal/pkg/hunterconfig/resources.go](../../internal/pkg/hunterconfig/resources.go); [internal/pkg/cmdutil/decimal_count.go](../../internal/pkg/cmdutil/decimal_count.go); [internal/pkg/hunter/resources.go](../../internal/pkg/hunter/resources.go); [internal/pkg/hunterconfig/report.go](../../internal/pkg/hunterconfig/report.go).

Focused regression pointers:

- [`TestHunterResourcesRejectInvalidAndOverflowingInputs`](../../cmd/hunt/resource_config_test.go)

- [`TestInvalidResourcesFailBeforeAllocationAndPersistentState`](../../internal/pkg/hunter/resources_test.go)

- [`TestCommonResourceReportOfflineAndDisabledScope`](../../internal/pkg/hunterconfig/resources_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. At committed HEAD 1d007cb7, destination_access and a
common configurable drain/total shutdown contract are absent. The fixed resource report
is not exhaustive effective configuration for every protocol, store and retry setting.
These tests do not directly cover all capacities across CLI/environment/YAML negative
inputs.

<a id="hc-03"></a>

### HC-03 — Ordinary live startup can succeed without working capture

Implementation state: **implemented**. Ordinary startup creates coordinated readiness
independently of installer presence, validates candidates/BPF, prepares sources and
filters before admission, waits for the generation and unwinds source failures.
Transport security validation precedes resource-bearing hunter setup.

Implementation: [internal/pkg/hunter/capture/manager.go](../../internal/pkg/hunter/capture/manager.go); [internal/pkg/capture/capture.go](../../internal/pkg/capture/capture.go); [internal/pkg/hunter/security.go](../../internal/pkg/hunter/security.go).

Focused regression pointers:

- [`TestOrdinaryStartWaitsForEverySourceAndRollsBack`](../../internal/pkg/hunter/capture/startup_test.go)

- [`TestOrdinaryStartReturnsSourceAndFilterFailures`](../../internal/pkg/hunter/capture/startup_test.go)

- [`TestCaptureReadinessGatesAllInterfacesAndClosesFailedGeneration`](../../internal/pkg/capture/capture_readiness_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Implemented for coordinated startup and failure
propagation. Controlled/file-backed interface fixtures include permission failure but do
not qualify actual privileged live NIC/backend behavior. An uncooperative backend opener
lacks a demonstrated bounded-cancellation guarantee.

<a id="hc-04"></a>

### HC-04 — Project effective rules before building every matcher

Implementation state: **implemented**. The common effective-policy projection detaches
and deduplicates definitions, excludes disabled/ineligible targets and validates
effective predicates, capabilities and conflicting IDs before matcher/capture
publication. BPF remains an admission restriction without creating application identity.

Implementation: [internal/pkg/filtering/effective_policy.go](../../internal/pkg/filtering/effective_policy.go); [internal/pkg/hunter/application_filter.go](../../internal/pkg/hunter/application_filter.go); [internal/pkg/hunter/capture/manager.go](../../internal/pkg/hunter/capture/manager.go).

Focused regression pointers:

- [`TestApplicationPolicyDefaultsDenyAndBPFHasNoApplicationIdentity`](../../internal/pkg/hunter/application_policy_test.go)

- [`TestRejectedApplicationCandidatePreservesMatcherAndProof`](../../internal/pkg/hunter/application_policy_test.go)

- [`TestCaptureBPFUsesOnlyEnabledExactTargetDistributedRules`](../../internal/pkg/hunter/capture/effective_policy_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Implemented for common policy publication. Projection
does not establish semantic completeness of every advertised protocol/backend
combination. Unsupported active families are rejected; dormant unsupported definitions
grant no output authority.

<a id="hc-05"></a>

### HC-05 — Semantic equality does not establish an uninterrupted selection lifetime

Implementation state: **partial**. Process-local ordinary selection uses fresh random
lifetimes, preserving only continuous equal definitions while ignoring cosmetic
revision/description and other-source targeting. Empty-policy lifetimes and original
direct/owner intersections prevent old evidence from reviving or rematching against new
predicates; ordinary proof stays distinct from authenticated capture policy.

Implementation: [internal/pkg/hunter/selection_proof.go](../../internal/pkg/hunter/selection_proof.go); [internal/pkg/pipeline/selection.go](../../internal/pkg/pipeline/selection.go).

Focused regression pointers:

- [`TestSelectionProofCannotReviveAfterPredicateInterruption`](../../internal/pkg/hunter/selection_proof_test.go)

- [`TestUnfilteredSelectionHasContinuousLifetime`](../../internal/pkg/hunter/selection_proof_test.go)

- [`TestSelectionProofRetainsOnlyUninterruptedOriginalMatches`](../../internal/pkg/hunter/selection_proof_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Local ordinary token behavior is implemented. These
tests do not qualify every stream-message, media and reliable-restart combination.
Cross-matcher/restart ordinary proof is intentionally nonportable; authenticated durable
provenance requires separate evidence.

<a id="hc-06"></a>

### HC-06 — Revalidate after queues, immediately before publication

Implementation state: **partial**. Ordinary memory/disk send admission intersects local
selection after pacing, under the publication fence and before encoding/send, trims
attribution and drops revoked products. Disk overflow preserves local value evidence
through selection sidecars.

Implementation: [internal/pkg/hunter/forwarding/manager.go](../../internal/pkg/hunter/forwarding/manager.go); [internal/pkg/hunter/buffer/disk_buffer.go](../../internal/pkg/hunter/buffer/disk_buffer.go).

Focused regression pointers:

- [`TestOrdinaryQueueFinalAdmissionUsesOriginalLifetimes`](../../internal/pkg/hunter/queued_selection_test.go)

- [`TestOrdinarySelectionIsCheckedAfterSlowDeadline`](../../internal/pkg/hunter/queued_selection_test.go)

- [`TestOrdinaryFinalIntersectionPrecedesAuthorityAttributionCheck`](../../internal/pkg/hunter/queued_selection_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Memory/disk tests cover remove-readd, new, equivalent
and partial predicates. Full finding also requires current destination permission,
reliable replay and all SIP/media paths; persistent destination access is absent at
HEAD. Publication after final admission does not retroactively revoke that admitted
send.

<a id="hc-07"></a>

### HC-07 — Attribution loses independently matching IDs

Implementation state: **partial**. IP and phone indexes retain ID lists and
independently satisfied exact/CIDR/endpoints/phone predicates. TLS handshake matching
deduplicates all matching SNI/fingerprint IDs under one snapshot. CurrentLocalSelection
keeps direct and inherited evidence separate.

Implementation: [internal/pkg/hunter/application_filter.go](../../internal/pkg/hunter/application_filter.go); [internal/pkg/hunter/filter/tls.go](../../internal/pkg/hunter/filter/tls.go); [internal/pkg/hunter/selection_proof.go](../../internal/pkg/hunter/selection_proof.go).

Focused regression pointers:

- [`TestIPAttributionIncludesEveryMatchingPredicate`](../../internal/pkg/hunter/attribution_test.go)

- [`TestPhoneAttributionIncludesDuplicateAndOverlappingSuffixes`](../../internal/pkg/hunter/attribution_test.go)

- [`TestTLSAttributionIncludesEveryMatchingFingerprint`](../../internal/pkg/hunter/filter/tls_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Identified IP/phone/TLS index behavior is
implemented, with IPv4/IPv6, duplicate/overlap/both-endpoint and mixed IP/phone
fixtures. Boolean batch checks do not qualify full attribution-vector parity across
CPU/SIMD/CUDA; hardware backend qualification remains separate.

<a id="hc-08"></a>

### HC-08 — Pattern languages and normalized field views need one definition

Implementation state: **partial**. Shared pattern code validates SIP edge/contains
grammar and literal-star escapes, whole-field glob stars, ASCII folding, domain
terminal-dot normalization and configured phone grammar separately from lenient
observed-number extraction. DNS/TLS matchers apply shared domain semantics and
fingerprint case rules.

Implementation: [internal/pkg/filtering/pattern.go](../../internal/pkg/filtering/pattern.go); [internal/pkg/filtering/glob.go](../../internal/pkg/filtering/glob.go); [internal/pkg/filtering/phone_pattern.go](../../internal/pkg/filtering/phone_pattern.go); [internal/pkg/hunter/filter/dns.go](../../internal/pkg/hunter/filter/dns.go); [internal/pkg/hunter/filter/tls.go](../../internal/pkg/hunter/filter/tls.go).

Focused regression pointers:

- [`TestSIPPatternDialectValidation`](../../internal/pkg/filtering/pattern_validation_semantics_test.go)

- [`TestPatternDialectsAndASCIIIdentity`](../../internal/pkg/filtering/pattern_validation_semantics_test.go)

- [`TestPhoneWildcardMatchesAcrossCPUAlgorithms`](../../internal/pkg/hunter/phone_pattern_parity_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. CPU linear/Aho-Corasick wildcard fixtures are
concrete; these tests do not establish every dialect's matching and attribution vectors
across CPU/SIMD/GPU/batch. Observed-number normalization intentionally stays lenient and
separate from configured-selector validation.

<a id="hc-09"></a>

### HC-09 — Capture-policy replacement is not uniformly transactional

Implementation state: **implemented**. Prepared ordinary/shared publication stages
independently owned matchers/admission participants and rejects stale commits.
Publication occurs once within the coordinated boundary. Prepublication failure retains
old authority; postpublication source failure preserves new lifetimes, fences admission
and exposes pending recovery without recreating old authority.

Implementation: [internal/pkg/hunter/prepared_application_policy.go](../../internal/pkg/hunter/prepared_application_policy.go); [internal/pkg/hunter/filtering/manager.go](../../internal/pkg/hunter/filtering/manager.go); [internal/pkg/hunter/capture/manager.go](../../internal/pkg/hunter/capture/manager.go); [internal/pkg/hunter/filtering/capture_policy.go](../../internal/pkg/hunter/filtering/capture_policy.go).

Focused regression pointers:

- [`TestPreparedApplicationPolicyAbortAndStaleCommitPreserveLifetime`](../../internal/pkg/hunter/prepared_application_policy_test.go)

- [`TestRealCapturePublicationFailureAndRetryPreserveCommittedLifetime`](../../internal/pkg/hunter/capture_publication_integration_test.go)

- [`TestSignedDesiredCommitAndApplicationPublicationHaveDistinctOutcomes`](../../internal/pkg/hunter/filtering/publication_recovery_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Implemented for prepared publication and explicit
fenced recovery. Staged APIs reject legacy admission observers without transactional
preparation. File-backed capture fixtures inject installation failure; native
accelerator/kernel/backend restoration under hardware faults remains unqualified by
these tests. Signed desired-state durability and application publication are distinct
outcomes.

<a id="hc-10"></a>

### HC-10 — Scope is narrower than the observations being combined

Implementation state: **partial**. Immutable observation scope owns source/file epoch,
interface/section IDs, ordered layers, IP version and unknown-vs-known facts. Physical
namespaces feed live streams, scoped fragments, SIP scheduling, TCP predecessor keys and
detector state. IPv6 scopes and detector domain budgets share aggregate reservations.

Implementation: [internal/pkg/observationscope/scope.go](../../internal/pkg/observationscope/scope.go); [internal/pkg/capture/live_stream_scope.go](../../internal/pkg/capture/live_stream_scope.go); [internal/pkg/capture/admission_scope.go](../../internal/pkg/capture/admission_scope.go); [internal/pkg/capture/defrag.go](../../internal/pkg/capture/defrag.go); [internal/pkg/capture/ipv6defrag.go](../../internal/pkg/capture/ipv6defrag.go); [internal/pkg/capture/sip_flow_classifier.go](../../internal/pkg/capture/sip_flow_classifier.go); [internal/pkg/capture/tcp_queue_order.go](../../internal/pkg/capture/tcp_queue_order.go); [internal/pkg/detector/detector.go](../../internal/pkg/detector/detector.go).

Focused regression pointers:

- [`TestAdmissionDomainsIsolateFragmentsAndESPCaches`](../../internal/pkg/capture/admission_scope_test.go)

- [`TestIPv6CaptureDomainsShareBudgetAndTelemetry`](../../internal/pkg/capture/ipv6_budget_test.go)

- [`TestLiveScopedDetectorSharesLimitsAndPreservesPublicFlowID`](../../internal/pkg/detector/live_scope_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. At HEAD, newCaptureDomainStates in
internal/pkg/capture/admission_scope.go creates a fresh
IPv4DefragmenterWithConfig(base4.config) for each installer domain, unlike shared IPv6
NewScope. capture.go calls it at line 1013, so nominal IPv4 capacity can multiply across
these owners. These tests do not qualify every analyzer/tunnel isolation/accounting
combination.

<a id="hc-11"></a>

### HC-11 — Packet capacities do not enforce a retained-payload envelope

Implementation state: **partial**. Shared retained-input byte reservations enforce a
regular-lane share, while forwarding payload leases cover merger/output, hunter batching
and route retirement, and native tap handoff. Shared storage is charged once and
released through refusal, transfer, cancellation and retirement.

Implementation: [internal/pkg/capture/packet_buffer_payload.go](../../internal/pkg/capture/packet_buffer_payload.go); [internal/pkg/capture/packet_buffer_forwarding_payload.go](../../internal/pkg/capture/packet_buffer_forwarding_payload.go); [internal/pkg/hunter/forwarding_payload.go](../../internal/pkg/hunter/forwarding_payload.go); [internal/pkg/processor/source/local.go](../../internal/pkg/processor/source/local.go).

Focused regression pointers:

- [`TestInputPayloadConcurrentCloseAndAdmissionReleaseExactlyOnce`](../../internal/pkg/capture/packet_buffer_payload_test.go)

- [`TestForwardingPayloadSurvivesRouteRetirementAndCountsSharedArraysOnce`](../../internal/pkg/hunter/forwarding_payload_integration_test.go)

- [`TestNativeForwardingPayloadSharedViewsAndConsumerCompletion`](../../internal/pkg/processor/source/forwarding_payload_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Complete the unified producer-wide parser, metadata
and contributor envelope across all independent retention owners. Queue and forwarding
limits are not a total RSS bound.

<a id="hc-12"></a>

### HC-12 — SIP promotion needs explicit policy and clock control

Implementation state: **implemented**. SIP scheduling examines packet-local bytes
without reconstruction. Complete-prefix promotion is the default; partial-prefix and
port hints are independent opt-ins. One scoped bidirectional owner applies deterministic
least-active eviction, deadline-before-refresh high-water expiry and terminal/SYN
handling. Observational snapshots do not advance the capture clock.

Implementation: [internal/pkg/capture/sip_flow_classifier.go](../../internal/pkg/capture/sip_flow_classifier.go); [internal/pkg/capture/packet_buffer_config.go](../../internal/pkg/capture/packet_buffer_config.go).

Focused regression pointers:

- [`TestTCPSIPFlowClassifierHintsArePacketLocalAndOptIn`](../../internal/pkg/capture/sip_flow_classifier_test.go)

- [`TestTCPSIPFlowClassifierQualifyingRefreshAndInclusiveHighWaterExpiry`](../../internal/pkg/capture/sip_flow_classifier_test.go)

- [`TestTCPSIPFlowClassifierDeterministicLeastActiveEviction`](../../internal/pkg/capture/sip_flow_classifier_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. No additional gap identified in this
scheduling-policy finding. Scheduling hints do not establish complete SIP semantic
reconstruction or selection authority.

<a id="hc-13"></a>

### HC-13 — IPv4 and IPv6 reconstruction need different amounts of work

Implementation state: **partial**. IPv4 reconstruction compares overlaps, invalidates
conflicts, preserves the zero-offset header and rejects incoming work at pressure. IPv6
separates atomic fragments and enforces finite shared datagram, fragment and payload
bounds across scoped owners. Both paths apply logical expiry before retained use,
including offline observation progress. Strict configuration resolves existing limits
before activation.

Implementation: [internal/pkg/capture/defrag.go](../../internal/pkg/capture/defrag.go); [internal/pkg/capture/ipv6defrag.go](../../internal/pkg/capture/ipv6defrag.go); [internal/pkg/capture/ipv6_context.go](../../internal/pkg/capture/ipv6_context.go); [internal/pkg/capture/defrag_config.go](../../internal/pkg/capture/defrag_config.go).

Focused regression pointers:

- [`TestIPv4PressureRejectsOnlyIncomingWorkAndRecovers`](../../internal/pkg/capture/defrag_security_test.go)

- [`TestIPv6ConcurrentScopesCannotMultiplyLimits`](../../internal/pkg/capture/ipv6_budget_test.go)

- [`TestIPv4OfflineOrdinaryRecordAdvancesExpiryBeforeBPF`](../../internal/pkg/capture/defrag_safety_integration_test.go)

Execution result: structured configuration and local live/offline diagnostics are
qualified in the [physical-pass follow-up](#hc-22-ordered-fragment-diagnostics).
The broader fragment-contributor original/provenance contract remains partial.
Optional eviction is unsupported; incoming rejection is the sole supported
capacity policy. Remote management snapshots are qualified in the
[remote publication follow-up](#hc-22-remote-fragment-telemetry); broader batch
and counter telemetry remains open.

<a id="hc-14"></a>

### HC-14 — Detector and general TCP limits need consistent exhaustion behavior

Implementation state: **partial**. Checked detector configuration rejects invalid
unlimited settings and owns finite limits. General event TCP admission refuses new
connections at the stream cap before allocation without flushing admitted connections,
with framing reservations. Existing shared bidirectional SIP quotas remain enforced
across shards.

Implementation: [internal/pkg/detector/config.go](../../internal/pkg/detector/config.go); [internal/pkg/detector/cache.go](../../internal/pkg/detector/cache.go); [internal/pkg/detector/flow_tracker.go](../../internal/pkg/detector/flow_tracker.go); [internal/pkg/eventanalysis/tcp_reassembly.go](../../internal/pkg/eventanalysis/tcp_reassembly.go).

Focused regression pointers:

- [`TestResolveLimitsStrictBoundedSettings`](../../internal/pkg/detector/config_test.go)

- [`TestRuntimeTCPAdmissionPreservesSplitHTTPAtCapacity`](../../internal/pkg/eventanalysis/tcp_admission_test.go)

- [`TestTCPSIPQuotaRefusalAcrossShardedPipeline`](../../internal/pkg/voip/tcp_admission_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Complete shared application payload, metadata and
contributor accounting and every parser-owner exhaustion combination. Legacy constructor
compatibility must not be confused with the checked bounded hunter path.

<a id="hc-15"></a>

### HC-15 — Link formats and offline hunter mode remain incomplete

Implementation state: **partial**. Local link identity is full-width, with cooked-v2
decoding and physical interface identity. Peer width negotiation restricts raw egress to
actual support. Hunter file capture runs ordered finite passes with joined native EOF,
reliable receipt drain, acknowledged final status and fresh pass owners without
replacing transport registration.

Implementation: [third_party/gopacket/layers/enums.go](../../third_party/gopacket/layers/enums.go); [internal/pkg/capture/outer_ip_framing.go](../../internal/pkg/capture/outer_ip_framing.go); [internal/pkg/hunter/capture/manager.go](../../internal/pkg/hunter/capture/manager.go); [internal/pkg/hunter/capture/offline_pass.go](../../internal/pkg/hunter/capture/offline_pass.go); [internal/pkg/hunter/offline_lifecycle.go](../../internal/pkg/hunter/offline_lifecycle.go).

Focused regression pointers:

- [`TestCookedV2FieldsDecodeIPAndDescribeOpaqueFrames`](../../internal/pkg/capture/cooked_v2_test.go)

- [`TestFiniteHunterStartDrainsFinalPartialBatchAndReceipt`](../../internal/pkg/hunter/offline_lifecycle_integration_test.go)

- [`TestFinitePacketHunterRepeatsWithFreshCustodyOnOneRegistration`](../../internal/pkg/hunter/offline_repeat_integration_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Qualify equivalent tap file lifecycle, provenance and
the complete packet/event mode matrix. Unknown preserved link codes remain opaque rather
than decoded. Dynamic policy replacement during an active finite pass is deliberately
refused.

<a id="hc-16"></a>

### HC-16 — Stream reconstruction must precede field-based selection

Implementation state: **partial**. HTTP, TLS and DNS completed-message selection
providers reconstruct before semantic selection, retain bounded contributing-original
evidence and require every applicable owner through final publication guards.
Unavailable fields cannot supply positive semantic proof, while independently valid IP
selection can survive unavailable message interpretation.

Implementation: [internal/pkg/hunter/http_selection_hunter.go](../../internal/pkg/hunter/http_selection_hunter.go); [internal/pkg/hunter/tls_packet_selection_hunter.go](../../internal/pkg/hunter/tls_packet_selection_hunter.go); [internal/pkg/hunter/dns_selection.go](../../internal/pkg/hunter/dns_selection.go); [internal/pkg/eventanalysis/dns_reassembly.go](../../internal/pkg/eventanalysis/dns_reassembly.go).

Focused regression pointers:

- [`TestDNSSelectionSplitTCPConfiguredPortPrecedenceAndCoalescedMessages`](../../internal/pkg/eventanalysis/dns_selection_test.go)

- [`TestTLSEventHunterReconstructsBeforeSelectionOnConfiguredPorts`](../../internal/pkg/hunter/tls_event_path_test.go)

- [`TestConcreteHTTPHunterPreservesOriginalsThroughProducerSeal`](../../internal/pkg/hunter/http_ingress_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Complete all protocol/output combinations,
fragment-contributor originals and cross-cutting parser metadata ownership. These
focused completed-message paths do not prove the whole matrix.

<a id="hc-17"></a>

### HC-17 — HTTP needs framing and command integration work

Implementation state: **partial**. Shared strict HTTP header and chunk framing rejects
ambiguous input. Completed-message packet and event selection use configured ports,
bounded previews, transaction correlation and original-owner authority. Hunter HTTPS
keylog content settings are rejected before startup rather than advertised as
operational decryption.

Implementation: [internal/pkg/http/framing.go](../../internal/pkg/http/framing.go); [internal/pkg/http/framing_chunks.go](../../internal/pkg/http/framing_chunks.go); [internal/pkg/hunter/http_selection.go](../../internal/pkg/hunter/http_selection.go); [internal/pkg/hunter/http_event_selection.go](../../internal/pkg/hunter/http_event_selection.go); [cmd/hunt/http.go](../../cmd/hunt/http.go).

Focused regression pointers:

- [`TestSharedHTTPFramingRejectsAmbiguousOrMalformedHeaders`](../../internal/pkg/http/framing_test.go)

- [`TestHTTPSelectionBoundedChunkedKeywordAndNextMessage`](../../internal/pkg/eventanalysis/http_selection_test.go)

- [`TestHTTPActualHunterCompletedSelectionTransport`](../../internal/pkg/hunter/http_event_path_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. HTTPS content filtering and authenticated
matched-session key delivery remain unsupported. Complete the packet/event/tap
cross-product and full parser-contribution ownership accounting.

<a id="hc-18"></a>

### HC-18 — TLS fingerprints must require complete, unambiguous input

Implementation state: **implemented**. TLS parsing requires complete valid hello framing
and extension vectors before exposing fingerprints. Malformed or duplicate extensions
are rejected; no-extension hellos receive fingerprints. Legacy and negotiated server
versions remain distinct, HelloRetryRequest is recognized and JA3/JA4 recipes retain
GREASE handling.

Implementation: [internal/pkg/tls/parser.go](../../internal/pkg/tls/parser.go); [internal/pkg/tls/ja3.go](../../internal/pkg/tls/ja3.go); [internal/pkg/tls/hello/retry.go](../../internal/pkg/tls/hello/retry.go).

Focused regression pointers:

- [`TestHelloRequiresCompleteUnambiguousFraming`](../../internal/pkg/tls/hello_validation_test.go)

- [`TestServerHelloPreservesLegacyVersionAndRecognizesRetry`](../../internal/pkg/tls/hello_validation_test.go)

- [`TestCalculateJA4ReferenceVector`](../../internal/pkg/tls/ja3_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. No additional gap identified in this
fingerprint-validity finding. ECH offer/outer visibility does not reveal encrypted inner
names. Broader transport selection and ownership qualification remain separate.

<a id="hc-19"></a>

### HC-19 — Mail command modes and SMTP transactions need reconciliation

Implementation state: **partial**. SMTP now uses bidirectional accepted-354 DATA
transitions, bounded folded headers, dot unstuffing, envelope resets and STARTTLS
opacity. Scoped native mail retention bounds include detached leases. Plaintext SMTP,
POP3, IMAP and combined packet modes resolve explicit body capture and protocol-specific
settings.

Implementation: [internal/pkg/email/smtp_session.go](../../internal/pkg/email/smtp_session.go); [internal/pkg/email/tcp_stream.go](../../internal/pkg/email/tcp_stream.go); [internal/pkg/email/tcp_buffer.go](../../internal/pkg/email/tcp_buffer.go); [cmd/hunt/email_config.go](../../cmd/hunt/email_config.go).

Focused regression pointers:

- [`TestSMTPFactoryCapturedDataFoldedHeadersDotUnstuffingAndReset`](../../internal/pkg/email/smtp_session_test.go)

- [`TestMailBufferQuotaIncludesDetachedLeasesAndDoesNotEvictOthers`](../../internal/pkg/email/mail_buffer_store_test.go)

- [`TestMailNativeSTARTTLSEncryptedOriginalsRequireIndependentSelection`](../../internal/pkg/hunter/mail_native_starttls_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Complete all mail packet/event/tap combinations and
every metadata/preview lifetime. POP3, IMAP and combined email event forwarding are
explicitly rejected; implicit-TLS content analysis remains unsupported.

<a id="hc-20"></a>

### HC-20 — SIP, media, SMS and general TCP need scope and ambiguity validation

Implementation state: **partial**. SIP and media retain direct/sticky selection proof
and authoritative ownership checks. SMS selection retains owner lifetimes through
producer sealing. Native and general event TCP paths compare retained overlap bytes and
fence conflicting semantic generations using scoped reconstruction ownership.

Implementation: [internal/pkg/hunter/hunter.go](../../internal/pkg/hunter/hunter.go); [internal/pkg/voip/hunter_sipflow.go](../../internal/pkg/voip/hunter_sipflow.go); [internal/pkg/capture/reassembly.go](../../internal/pkg/capture/reassembly.go); [internal/pkg/reassembly/tcpassembly.go](../../internal/pkg/reassembly/tcpassembly.go); [internal/pkg/eventanalysis/tcp_reassembly.go](../../internal/pkg/eventanalysis/tcp_reassembly.go).

Focused regression pointers:

- [`TestHunterRTPRequiresAuthoritativeOwnership`](../../internal/pkg/voip/hunter_sipflow_test.go)

- [`TestHunterSMSRetainsSelectionCheckUntilProducerSeal`](../../internal/pkg/voip/hunter_sms_test.go)

- [`TestTCPAssemblerForwardsRetainedOverlapCheckerAndCountsConflict`](../../internal/pkg/capture/reassembly_retained_overlap_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Qualify the complete forked-dialog, re-INVITE/UPDATE,
early-media, endpoint-reuse and ambiguity matrix and multipart
duplicate/conflict/expiry/revocation cases through actual packet and event transports.
Complete every parser-held contributor envelope.

<a id="hc-21"></a>

### HC-21 — RADIUS, SSH and DNS notices exist; reconnect and boundary coverage remain

Implementation state: **partial**. Hunter RADIUS interpretation belongs to a
capture-lifetime processor borrowed by replaceable transports. DNS legacy tracking wraps
the bounded scoped shared correlator, validates whole wire input and requires native TCP
generation; observation progress drives expiry without a janitor. SSH/HASSH and DNS
notices have actual hunter transport and output paths.

Implementation: [internal/pkg/hunter/hunter.go](../../internal/pkg/hunter/hunter.go); [internal/pkg/hunter/reliable_packets.go](../../internal/pkg/hunter/reliable_packets.go); [internal/pkg/dns/tracker.go](../../internal/pkg/dns/tracker.go); [internal/pkg/dns/tracker_tcp.go](../../internal/pkg/dns/tracker_tcp.go).

Focused regression pointers:

- [`TestHunterRADIUSCaptureLifetimeSurvivesTransportReplacement`](../../internal/pkg/hunter/radius_capture_lifetime_test.go)

- [`TestSSHActualHunterTransportSubscriptionAndLog`](../../internal/pkg/hunter/ssh_path_test.go)

- [`TestDNSNoticeActualHunterRejectsPeerWithoutNoticeSupport`](../../internal/pkg/hunter/dns_notice_path_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Complete the truncation, role, scoped-heuristic,
reconnect and optional-kind loss matrix across packet/event/tap paths. Existing
foundations and targeted end-to-end tests do not establish every combination.

<a id="hc-22"></a>

### HC-22 — Encapsulation loses the full observation chain

Implementation state: **partial**. Versioned packet-view recipes bound nested VXLAN and
ESP-NULL traversal to sixteen steps and preserve validated nonfragment physical
bytes/link format separately from analysis views. Supported orders replay explicitly.
Opaque, malformed and depth-exhausted inner content cannot expose positive semantic
layers, while validated outer IP facts remain independently eligible.

Implementation: [internal/pkg/packetview/recipe.go](../../internal/pkg/packetview/recipe.go); [internal/pkg/packetview/decode.go](../../internal/pkg/packetview/decode.go); [internal/pkg/packetview/transform.go](../../internal/pkg/packetview/transform.go); [internal/pkg/capture/capture.go](../../internal/pkg/capture/capture.go).

Focused regression pointers:

- [`TestRecipeReplaysBothNestedOrders`](../../internal/pkg/packetview/recipe_test.go)

- [`TestDecoderStopsBeforeNestedFramesAndDepthExhaustion`](../../internal/pkg/packetview/recipe_test.go)

- [`TestOriginalRecordOwnsBytesRecipeAndPhysicalMetadata`](../../internal/pkg/packetview/recipe_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Complete retention of every contributing original
fragment and the observation-chain provenance contract across every consumer.
Unsupported or encrypted tunnels remain opaque rather than implicitly decoded.

<a id="hc-23"></a>

### HC-23 — Sender startup needs a policy and flow-control admission barrier

Implementation state: **implemented**. Current packet and event senders keep data
admission gated until stream readiness, initial control and required pending policy
commit. This covers preexisting memory/disk backlog and initial PAUSE within the
implemented transport profiles.

Implementation: [internal/pkg/hunter/connection/manager.go](../../internal/pkg/hunter/connection/manager.go); [internal/pkg/hunter/forwarding/manager.go](../../internal/pkg/hunter/forwarding/manager.go); [internal/pkg/hunter/eventforwarding/client.go](../../internal/pkg/hunter/eventforwarding/client.go).

Focused regression pointers:

- [`TestBacklogAdmissionWaitsForPendingPolicy`](../../internal/pkg/hunter/connection/admission_test.go)

- [`TestDiskBacklogWaitsForAdmissionAndInitialPause`](../../internal/pkg/hunter/forwarding/pacing_test.go)

- [`TestEventCandidateAdmissionWaitsForPolicyCommit`](../../internal/pkg/hunter/eventforwarding/pacing_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. The evidence qualifies the implemented startup
profiles and controlled transport/policy boundaries; it does not establish
interoperability with arbitrary external peers.

<a id="hc-24"></a>

### HC-24 — Control envelopes must be validated before any state mutation

Implementation state: **implemented**. Raw control presence variants validate before
readiness, pacing or custody mutation. Event acceptance and subsequent controls validate
kinds, flow/error semantics and offered-history ACK/NACK bounds before retirement;
persisted offer history supports reconnect and recovery.

Implementation: [internal/pkg/hunter/packetforwarding/client.go](../../internal/pkg/hunter/packetforwarding/client.go); [internal/pkg/hunter/eventforwarding/client.go](../../internal/pkg/hunter/eventforwarding/client.go); [internal/pkg/hunter/eventspool/spool.go](../../internal/pkg/hunter/eventspool/spool.go).

Focused regression pointers:

- [`TestRawPresenceVariantsAndWholeEnvelopeValidation`](../../internal/pkg/hunter/packetforwarding/controls_test.go)

- [`TestRawReadinessPresenceAndInvalidCombinedEnvelopeAreAtomic`](../../internal/pkg/hunter/packetforwarding/control_atomicity_test.go)

- [`TestEventOfferHistorySurvivesRestart`](../../internal/pkg/hunter/eventforwarding/controls_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Legacy event manifests require replay to establish
offered history before acknowledgement. Qualification is bounded to the supported
versioned raw/event control contracts.

<a id="hc-25"></a>

### HC-25 — SLOW must be a persistent admission state

Implementation state: **implemented**. Persistent monotonic admission deadlines pace
packet and event data while SLOW, survive packet connection replacement and keep
controls responsive. Negotiated independent loss reporting can pass unsent payload
without granting payload custody.

Implementation: [internal/pkg/hunter/pacing/pacing.go](../../internal/pkg/hunter/pacing/pacing.go); [internal/pkg/hunter/forwarding/manager.go](../../internal/pkg/hunter/forwarding/manager.go); [internal/pkg/hunter/eventforwarding/client.go](../../internal/pkg/hunter/eventforwarding/client.go); [internal/pkg/hunter/packetforwarding/client.go](../../internal/pkg/hunter/packetforwarding/client.go).

Focused regression pointers:

- [`TestSlowDeadlineSurvivesPacketConnectionGeneration`](../../internal/pkg/hunter/forwarding/pacing_test.go)

- [`TestEventSlowDeadlinesKeepControlsResponsive`](../../internal/pkg/hunter/eventforwarding/pacing_test.go)

- [`TestIndependentLossReportPassesUnsentPayloadWithoutCustodyAdvance`](../../internal/pkg/hunter/eventforwarding/loss_reports_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Legacy receivers lacking negotiated independent
event-loss reporting do not gain that service implicitly. The implemented claim applies
to current negotiated lanes.

<a id="hc-26"></a>

### HC-26 — Destination blocking is distinct from route failure

Implementation state: **partial**. Reliable raw records, recovery and signed receipt
validation bind source/session, logical destination and acknowledgement scope.
Retirement recovery preserves that sealed identity.

Implementation: [internal/pkg/packetspool/types.go](../../internal/pkg/packetspool/types.go); [internal/pkg/packetspool/spool.go](../../internal/pkg/packetspool/spool.go); [internal/pkg/hunter/packetforwarding/config.go](../../internal/pkg/hunter/packetforwarding/config.go); [internal/pkg/hunter/reliable_packets.go](../../internal/pkg/hunter/reliable_packets.go); [internal/pkg/hunter/eventspool/spool.go](../../internal/pkg/hunter/eventspool/spool.go).

Focused regression pointers:

- [`TestRestartIdentityOwnershipAndReceiptBinding`](../../internal/pkg/packetspool/spool_test.go)

- [`TestOpenRetirementRecoveryValidatesThenRestoresSealedIdentity`](../../internal/pkg/packetspool/retirement_recovery_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Committed HEAD lacks durable destination access
blocking/quarantine across equivalent endpoints and restart, explicit authenticated
re-enable, administrative purge with committed exact loss, and an event destination
namespace/binding. Unfinished worktree destination changes are excluded.

<a id="hc-27"></a>

### HC-27 — Hunter client API-key authentication is missing

Implementation state: **implemented**. Hunter configuration accepts optional
printable-ASCII credentials with a 4096-byte maximum, rejects invalid values before
state/connectivity, requires TLS for configured keys and omits credential bytes from
errors. Per-RPC credentials on both management and data connections cover unary and
streaming services, reconnects and hook-created clients.

Implementation: [cmd/hunt/common_config.go](../../cmd/hunt/common_config.go); [internal/pkg/hunter/connection/security.go](../../internal/pkg/hunter/connection/security.go); [internal/pkg/hunter/connection/manager.go](../../internal/pkg/hunter/connection/manager.go).

Focused regression pointers:

- [`TestHunterAPIKeyPrecedenceAndValidation`](../../cmd/hunt/security_test.go)

- [`TestValidateAPIKey`](../../internal/pkg/hunter/connection/security_test.go)

- [`TestAPIKeyDialOptionsCoverAllRPCsAndReconnects`](../../internal/pkg/hunter/connection/security_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. This is credential validation and propagation, not an
additional per-hunter identity authorization model. Empty credentials mean omission.

<a id="hc-28"></a>

### HC-28 — Normalize production guards and validate TLS early

Implementation state: **implemented**. Common strict production-boolean handling and TLS
validation reject unsafe combinations before durable state or capture activation,
including invalid roots and client certificate/key pairing. Reconnection revalidates
credentials. Reliable raw delivery requires verified mutual TLS, and verified TLS 1.2
compatibility is supported.

Implementation: [internal/pkg/tlsutil/client_policy.go](../../internal/pkg/tlsutil/client_policy.go); [internal/pkg/tlsutil/tlsutil.go](../../internal/pkg/tlsutil/tlsutil.go); [internal/pkg/hunter/connection/security.go](../../internal/pkg/hunter/connection/security.go); [internal/pkg/hunter/security.go](../../internal/pkg/hunter/security.go); [cmd/hunt/hunt.go](../../cmd/hunt/hunt.go).

Focused regression pointers:

- [`TestProductionModeStrictCommonPolicy`](../../internal/pkg/tlsutil/production_test.go)

- [`TestNewValidatesSecurityBeforePersistentState`](../../internal/pkg/hunter/security_test.go)

- [`TestHunterRejectsMalformedProductionBeforePersistentState`](../../internal/pkg/hunter/security_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Qualification covers the existing transport profiles;
external deployment certificate provisioning is outside this evidence.

<a id="hc-29"></a>

### HC-29 — Canonical signed-wire handling needs an explicit compatibility boundary

Implementation state: **implemented**. Protected protobuf schemas receive bounded
raw-wire ambiguity checks before typed allocation, with 4 MiB policy, 10000-filter,
depth-32 and 100000-field limits. Golden authenticated inputs and versioned signing
profiles preserve explicit legacy receipt/media boundaries. Incompatible assigned hunter
IDs are rejected without relabeling retained custody.

Implementation: [internal/pkg/signedwire/registry.go](../../internal/pkg/signedwire/registry.go); [internal/pkg/signedwire/validate.go](../../internal/pkg/signedwire/validate.go); [internal/pkg/signedwire/grpc.go](../../internal/pkg/signedwire/grpc.go); [internal/pkg/signedwire/limits.go](../../internal/pkg/signedwire/limits.go); [internal/pkg/filterpolicy/decode.go](../../internal/pkg/filterpolicy/decode.go); [internal/pkg/filterpolicy/signature.go](../../internal/pkg/filterpolicy/signature.go); [internal/pkg/filterpolicy/selection.go](../../internal/pkg/filterpolicy/selection.go); [internal/pkg/packetreceipt/receipt.go](../../internal/pkg/packetreceipt/receipt.go); [internal/pkg/hunter/connection/manager.go](../../internal/pkg/hunter/connection/manager.go).

Focused regression pointers:

- [`TestPolicyEnvelopeBudgetsBeforeAllocation`](../../internal/pkg/signedwire/validate_test.go)

- [`TestGRPCRejectsRawPolicyResponsesBeforeUnaryAndStreamTypedDecode`](../../internal/pkg/signedwire/grpc_test.go)

- [`TestSigningProfilesAuthenticateGoldenInputsAcrossReceivers`](../../internal/pkg/filterpolicy/signature_profiles_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Canonical handling is schema- and profile-specific;
it does not establish canonical validation for arbitrary opaque application payloads.

<a id="hc-30"></a>

### HC-30 — Shutdown must join every owner within one total budget

Implementation state: **partial**. All Hunter command paths join the real run owner;
single-run and close fences preserve stores while capture remains active. Transport
cleanup cancels/closes and joins sender/receiver owners before replacement. Terminal
results survive cleanup, and finite passes join protocol EOF, custody and final status
publication.

Implementation: [cmd/hunt/runtime.go](../../cmd/hunt/runtime.go); [internal/pkg/hunter/lifecycle.go](../../internal/pkg/hunter/lifecycle.go); [internal/pkg/hunter/health.go](../../internal/pkg/hunter/health.go); [internal/pkg/hunter/connection/manager.go](../../internal/pkg/hunter/connection/manager.go); [internal/pkg/hunter/connection/heartbeat.go](../../internal/pkg/hunter/connection/heartbeat.go); [internal/pkg/hunter/offline_lifecycle.go](../../internal/pkg/hunter/offline_lifecycle.go).

Focused regression pointers:

- [`TestOrdinaryHunterCancellationWaitsForOwnerAndPreservesResult`](../../cmd/hunt/runtime_test.go)

- [`TestHunterStartRetainsStoreUntilCaptureOwnerActuallyExits`](../../internal/pkg/hunter/lifecycle_test.go)

- [`TestSendTimeoutCancelsExactGenerationAndForcesTransportClose`](../../internal/pkg/hunter/connection/manager_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. A uniform shutdown origin and one total deadline
across capture, protocol finalization, drain, transport and store stages remain absent,
as does the complete clean/incomplete-delivery/cleanup-failure outcome contract. Cleanup
still performs unbounded joins after grace/forced transport close; preserving ownership
is not proof of bounded total shutdown.

<a id="hc-31"></a>

### HC-31 — Counter boundaries and availability need completion

Implementation state: **partial**. Original capture accounting includes queue-refused
input before dequeue. Collector epochs, saturation and snapshot barriers survive
route/buffer replacement; capture retirement, producer retirement and final memory/disk
queue refusals have separate measurements. SIP demotion remains nonloss. Eventanalysis,
packet deduplication and DHCP/NTP owners have additional independent diagnostic
lifetimes.

Implementation: [internal/pkg/hunter/stats/collector.go](../../internal/pkg/hunter/stats/collector.go); [internal/pkg/hunter/stats/counters.go](../../internal/pkg/hunter/stats/counters.go); [internal/pkg/hunter/connection/manager.go](../../internal/pkg/hunter/connection/manager.go); [internal/pkg/hunter/forwarding/manager.go](../../internal/pkg/hunter/forwarding/manager.go); [internal/pkg/eventanalysis/counters.go](../../internal/pkg/eventanalysis/counters.go); [internal/pkg/dhcp/association.go](../../internal/pkg/dhcp/association.go); [internal/pkg/ntp/association.go](../../internal/pkg/ntp/association.go).

Focused regression pointers:

- [`TestCollectorSnapshotBarrierPreservesCausalCapturedMatchedCounts`](../../internal/pkg/hunter/stats/counters_test.go)

- [`TestRouteAndBufferReplacementShareHeartbeatBatchLifetimeAndSaturation`](../../internal/pkg/hunter/connection/counter_snapshot_test.go)

- [`TestActualQueueRefusalsDistinguishSuccessfulSpill`](../../internal/pkg/hunter/forwarding/queue_refusals_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. The collector bufferBytes gauge still has no
production SetBufferBytes wiring. Legacy BatchChannelDrops includes unclassified
nonqueue post-capture rejections. Full intentional-rejection/revocation/transport reason
populations and every separately owned diagnostic counter family remain incomplete;
inventory, DNS and conntrack cumulative diagnostics still contain plain increments. This
is not complete producer-owned memory accounting.

<a id="hc-32"></a>

### HC-32 — Resource sampling is partly complete; fault-aware health is not

Implementation state: **partial**. Linux samples refresh visible memory hierarchy limits
with independent RSS/limit availability and immutable sample timestamps. Health
distinguishes connection lifecycle, source activation/finite drain and authority from
terminal producer/source faults; warning ratios are explicitly labelled heuristics.
Negotiated heartbeat generations protect replacement health, with an explicit legacy
limitation. Raw producer age exposes empty, known, unavailable and restored-unknown
states until committed retirement.

Implementation: [internal/pkg/sysmetrics/collector.go](../../internal/pkg/sysmetrics/collector.go); [internal/pkg/sysmetrics/collector_linux.go](../../internal/pkg/sysmetrics/collector_linux.go); [internal/pkg/sysmetrics/memory_linux.go](../../internal/pkg/sysmetrics/memory_linux.go); [internal/pkg/sysmetrics/cgroup_sample_linux.go](../../internal/pkg/sysmetrics/cgroup_sample_linux.go); [internal/pkg/hunter/connection/manager.go](../../internal/pkg/hunter/connection/manager.go); [internal/pkg/hunter/connection/heartbeat.go](../../internal/pkg/hunter/connection/heartbeat.go); [internal/pkg/hunter/filtering/capture_policy.go](../../internal/pkg/hunter/filtering/capture_policy.go); [internal/pkg/processor/hunter/manager.go](../../internal/pkg/processor/hunter/manager.go); [internal/pkg/hunter/reliable_packets.go](../../internal/pkg/hunter/reliable_packets.go); [internal/pkg/packetreceipt/stats.go](../../internal/pkg/packetreceipt/stats.go).

Focused regression pointers:

- [`TestMemorySampleRefreshesAndClearsFailures`](../../internal/pkg/sysmetrics/memory_linux_test.go)

- [`TestActualDurableSinkFaultSurvivesHealthyHeartbeatAcknowledgements`](../../internal/pkg/hunter/health_heartbeat_fault_test.go)

- [`TestStatusAgeRecoveredHeadIsUnknownUntilItsCommittedRetirement`](../../internal/pkg/packetspool/status_age_test.go)

Execution result: **not-run individually for this ledger**; see the executed
package/suite qualification above. Receiver packetreceipt.Stats still derives oldest age
from persisted AcceptedNS and time.Since, clamps negative values to zero, and lacks
recovered-origin trust/availability distinction. Linux fixtures do not establish
non-Linux resource behavior or every host cgroup layout. Broader fault/authority cause
detail remains separate from the implemented scalar health and selection surfaces;
legacy delayed-first heartbeats do not provide generation proof.


<a id="hc-26-follow-up"></a>

## HC-26 follow-up — Authenticated event receiver binding

This follow-up extends the earlier `1d007cb7` snapshot. HC-26 remains **partial**:
event receiver binding is implemented, while durable access blocking, explicit
re-enable and administrative purge with committed exact loss remain open. The
other baseline finding classifications are unchanged.

Hunter and processor/tap upstream event senders now bind a producer session to
an explicit logical immediate receiver and its pinned TLS leaf public key. The
receiver binds its WAL to its logical destination. Routing between equivalent
endpoints preserves those identities; it cannot relabel retained work. Verified
mutual TLS and strict versioned metadata/header checks precede payload, sender
readiness and offered progress. Reliable production paths require the binding;
bound paths reject packet fallback. Explicit legacy unbound `memory_only` paths
retain their existing semantics. An ACK continues to mean immediate-receiver
admission or WAL custody under the negotiated profile.

Sender session policy, manifests and journals use version 2; bound receiver
checkpoints use version 3 and an incompatible destination-bearing WAL header.
Record payload schemas and receipt/signature inputs are unchanged. Recovery
checks destination ownership before repair, truncation, synchronization or
cleanup. Nonempty legacy backlog is refused unchanged, interrupted initialization
retains authority, and completed binding cannot silently recreate missing WAL
custody. A drained bound store remains immutable.

The following focused executions passed with races and three repetitions:

| Boundary | Focused regression examples | Observed result |
| --- | --- | --- |
| Sender recovery and uncertain custody | [`TestBoundRecoveryRefusalPrecedesJournalRepairAndCleanup`, `TestBoundACKUncertaintyRetainsExactLossOfferAndCustody`](../../internal/pkg/hunter/eventspool/destination_test.go) | Passed in the full spool race suite, three repetitions. |
| Receiver ownership and corruption | [`TestEventIngressDestinationPreflightPreservesLegacyBytes`, `TestCompletedEventIngressBindingRejectsLostWALOnlyCustodyUnchanged`](../../internal/pkg/processor/event_destination_recovery_test.go) | Passed in focused receiver races, three repetitions. |
| Actual upstream authentication and replay | [`TestUpstreamDestinationRejectsHeadersAndPeerBeforeReadinessOrOpen`, `TestUpstreamRouteReauthenticatesBeforeOpenAndOfferedHistory`, `TestUpstreamBoundReplaySurvivesEquivalentEndpointAndRouterRestart`](../../internal/pkg/processor/upstream/event_destination_test.go) | Passed in the full upstream race suite, three repetitions. |
| Hunter EOF and retained prefix | [`TestFiniteHunterEventsDrainRealEOFAndCorruptPrefix`, `TestFiniteHunterEventsDrainRecoveredPrefixBeforeNewTail`](../../internal/pkg/hunter/offline_events_integration_test.go) | Passed in focused finite/initial-policy races, three repetitions. |
| Actual processor pause/loss/reconnect and hierarchy | [`TestEventLossRPCPausedRealProcessorPreservesOrderedCustody`](../../internal/pkg/processor/event_loss_rpc_test.go), [`TestNetworkGRPCHierarchyAndSubscription`](../../internal/pkg/processor/network_grpc_path_test.go) | Passed in focused processor transport races, three repetitions. |

Constructor/command regressions also cover the live-profile bypass, strict setting
precedence, partial/non-string binding input and IDs that cannot be transmitted
in ordinary gRPC metadata. Final ordinary and LI affected race suites, `make test`, build-matrix/vet,
LI exclusion and all manual editions passed; the plan records their scope. Privileged
live capture, CUDA and arbitrary external-peer interoperability remain **not-run**.
This increment does not qualify the remaining administrative destination controls.

Exact implementation artifacts for this follow-up are identified below. These
Git blobs supplement the baseline revision table; they are content revisions,
not additional on-wire version numbers.

| Artifact | Path | Git blob |
| --- | --- | --- |
| Metadata/TLS binding | [internal/pkg/eventdest/binding.go](../../internal/pkg/eventdest/binding.go) | `360fa4b2cc63c7904762ea374dd2c0cb38f79adb` |
| Sender policy and format | [internal/pkg/hunter/eventspool/spool.go](../../internal/pkg/hunter/eventspool/spool.go) | `14733d7352e9c2e069aeddae815dba24a8bdd0a1` |
| Sender recovery | [internal/pkg/hunter/eventspool/storage.go](../../internal/pkg/hunter/eventspool/storage.go) | `7f9c41d90efbc4ca9d44d1dea6111d149c573c8d` |
| Sender destination preflight | [internal/pkg/hunter/eventspool/destination.go](../../internal/pkg/hunter/eventspool/destination.go) | `743f888e4f55bb1b308b2c4d9f49b8a338efb92e` |
| Receiver ingress/WAL | [internal/pkg/processor/event_ingress.go](../../internal/pkg/processor/event_ingress.go) | `f67e3c49d6603277beafb3368e35be11482e69ba` |
| Receiver destination recovery | [internal/pkg/processor/event_destination.go](../../internal/pkg/processor/event_destination.go) | `a85514afeb250270115e0fbcd71d378a838276c4` |
| Sender publication boundary | [internal/pkg/hunter/eventforwarding/client.go](../../internal/pkg/hunter/eventforwarding/client.go) | `99fbcd2f51e88438ecc9740f8ea2c0b46dc4a5fb` |
| Upstream authentication | [internal/pkg/processor/upstream/manager.go](../../internal/pkg/processor/upstream/manager.go) | `c6dd50f57a5a4052dac19290cafb417cab2a2b14` |

<a id="hc-26-raw-access"></a>

## HC-26 follow-up — Raw access checkpoint and payload fence

HC-26 remains **partial**. Raw storage now persists an enabled/blocked state,
bounded reason and generation through private/encrypted recovery, provenance,
retirement and epoch changes. Enqueue and final transport admission observe it;
already admitted payload receipts, exact loss accounting and expiry retain their
existing authority. A failed block publication closes the current owner's gate,
and a failed reblock cannot be cleared by an older authentication callback.

This is an internal foundation: the enable method requires caller-provided
authentication and explicit local intent. Command/authentication wiring, event
access persistence, destination-wide upstream ownership and administrative purge
remain open. No access configuration flag is exposed. See the
[storage and caller contract](../design/raw-destination-access.md).

The optional raw checkpoint extension has its own version `1`; base checkpoint
versions retain their existing meanings. Strict earlier readers reject the new
field before cleanup. It remains present after enable or drain, so downgrading an
upgraded store is unsupported. Event and receipt wire schemas are unchanged.

| Boundary | Executed regression examples | Observed result |
| --- | --- | --- |
| Restart and failed/uncertain publication | [`TestDestinationAccessRestartCustodyAndStaleEnable`, `TestDestinationAccessPublicationOutcomes`, `TestFailedReblockCannotReleaseEarlierAuthentication`](../../internal/pkg/packetspool/destination_access_test.go) | Full raw-spool race suite, three repetitions: passed (1.881s). |
| Malformed extension and old-reader refusal | [`TestDestinationAccessMalformedRecoveryPreservesDisk`, `TestDestinationAccessExtensionValidationCloneAndOlderReader`](../../internal/pkg/packetspool/destination_access_test.go) | Same executed raw-spool suite: passed; disk evidence remains unchanged on refusal. |
| Receipts, loss-only progress and block during pacing | [`TestAdmittedRawReceiptCanSettleCustodyAfterDestinationBlock`, `TestBlockedRawSenderKeepsLossCustodyAndResumesSamePayload`, `TestRawDestinationBlockDuringAdmissionFencesSelectedPayload`](../../internal/pkg/hunter/packetforwarding/destination_access_test.go) | Full raw-forwarding race suite, three repetitions: passed (4.453s). |
| State validation and stale generations | [`TestDefaultAndBlockEnableLifetime`, `TestEveryBlockFencesEarlierAuthenticatedEnable`](../../internal/pkg/destinationaccess/state_test.go) | Full model race suite, three repetitions: passed (1.013s). |

Affected LI races also pass for the model, raw spool, all hunter packages and
hunt/tap commands. `make test` passes its all-tag and dedicated LI suites;
`make build-matrix verify-no-li` passes non-CUDA builds, vet and LI exclusion.
This qualification uses the committed event schema; unrelated
local API drafts are excluded through an overlay. Privileged live capture and
CUDA remain **not-run**. There is no manual behavior change in this increment.

| Artifact | Path | Git blob |
| --- | --- | --- |
| Access model | [internal/pkg/destinationaccess/state.go](../../internal/pkg/destinationaccess/state.go) | `e8a29baa514b585095c4247a31695073839c2d38` |
| Raw state publication | [internal/pkg/packetspool/destination_access.go](../../internal/pkg/packetspool/destination_access.go) | `bd223930314d6d94263fc9d7af8ab08753b02acb` |
| Raw checkpoint extension | [internal/pkg/packetspool/types.go](../../internal/pkg/packetspool/types.go) | `dd5dcca278d2cee7076226f49205cf48510b5715` |
| Final payload admission | [internal/pkg/hunter/packetforwarding/client.go](../../internal/pkg/hunter/packetforwarding/client.go) | `0ebbade3c6035ebb439a470e76427b01d741d9ea` |

<a id="hc-26-event-access"></a>

## HC-26 follow-up — Event access storage and final offer fence

HC-26 remains **partial**. Event-spool access state now survives journal and
checkpoint recovery and drained session reset. Ordinary production and replay
observe the gate; exact loss, valid earlier receipts and independent loss offers
retain their separate authority. Blocked retention expires records without a new
enqueue, committing exact omission coverage before file deletion. An already
assigned event becomes an exact omission without permanently disabling the sink.

First access mutation publishes sticky sender storage version `3`; older readers
reject that version. The new format requires access state and strict JSON grammar,
while legacy metadata cannot hide an access field. Access stays separate from
immutable session policy, and an upgraded unbound backlog cannot silently acquire
a destination. Unbound sessions cannot re-enable. Full current policy and blocked
generation comparisons reject stale callbacks, including after failed reblock
and same-handle recovery. See the [internal contract](../design/event-destination-access.md).

| Boundary | Executed regression examples | Observed result |
| --- | --- | --- |
| Restart, session reset and failed reblock | [`TestEventDestinationAccessRestartReceiptAndSessionReset`, `TestEventDestinationAccessFailedReblockCannotReleaseEarlierAuthentication`](../../internal/pkg/hunter/eventspool/destination_access_test.go) | Full spool race suite, three repetitions: passed (13.312s). |
| Upgrade/journal publication and retention custody | [`TestEventDestinationAccessUpgradePublicationOutcomes`, `TestEventDestinationAccessJournalPublicationOutcomes`, `TestEventDestinationAccessRetentionCommitsExactLossBeforeDeleting`](../../internal/pkg/hunter/eventspool/destination_access_test.go) | Same full executed suite: passed; includes known failure, uncertainty and committed-error cases. |
| Cumulative versus independent loss offers | [`TestEventDestinationAccessLossOfferCannotAdmitEarlierBlockedPayload`](../../internal/pkg/hunter/eventspool/destination_access_test.go), [`TestBlockedEventSenderReportsLossWithoutCustodyAdvanceAndResumes`](../../internal/pkg/hunter/eventforwarding/destination_access_test.go) | Spool and forwarding race suites, three repetitions: passed; later loss-only offer cannot retire unsent ordinary payload. |
| Block during pacing, sink resume and idle expiry | [`TestEventBlockDuringPacingPreservesOfferAndAdmittedReceipt`, `TestBlockedEventSinkRetainsExactOmissionAndCanEnable`, `TestIdleEventBlockWakesRetentionWithoutNewEnqueue`](../../internal/pkg/hunter/eventforwarding/destination_access_test.go) | Full forwarding race suite, three repetitions: passed (10.171s). |
| Malformed metadata and downgrade | [`TestEventDestinationAccessMalformedRecoveryPreservesDisk`, `TestEventDestinationAccessStorageDowngradeFenceAndLegacyBinding`](../../internal/pkg/hunter/eventspool/destination_access_test.go) | Same executed spool suite: passed. Downgrade test reproduces baseline version predicates and reads actual headers; an older executable was not run. |

The bound forwarding fixture uses real verified TLS peer state to exercise the
internal sender check. It does not qualify end-to-end command/gRPC authorization.
Command/authentication wiring, shared destination ownership across new upstream
routes and administrative purge remain open. Pending loss-carrier creation stays
with its producer owner. Event wire/schema, receipt inputs and receiver storage
are unchanged; qualification uses the committed event API. No manual behavior
changes in this increment. Privileged live capture and CUDA remain **not-run**.

`make test` passes all-tag integration and dedicated LI packages.
`make build-matrix verify-no-li` passes supported non-CUDA builds, package
compilation, vet and LI exclusion.
Affected LI races pass for all hunter packages, processor/upstream, full processor
and hunt/process/tap commands.

| Artifact | Path | Git blob |
| --- | --- | --- |
| Access and retention owner | [internal/pkg/hunter/eventspool/destination_access.go](../../internal/pkg/hunter/eventspool/destination_access.go) | `94ef136ec0a4a68e258706c0baf5747bba183ecd` |
| Version and binding validation | [internal/pkg/hunter/eventspool/destination.go](../../internal/pkg/hunter/eventspool/destination.go) | `45ea0cd982ff276e1196cce445915c1f9fa18967` |
| Enqueue and final offer boundary | [internal/pkg/hunter/eventspool/spool.go](../../internal/pkg/hunter/eventspool/spool.go) | `5dd7f011a7db84079e4a3abe60f2ac1dbde0b7ad` |
| Journal/checkpoint ownership | [internal/pkg/hunter/eventspool/storage.go](../../internal/pkg/hunter/eventspool/storage.go) | `19c5e843e7941da3297a64fa1adc4274e208542f` |
| Forwarding park and maintenance | [internal/pkg/hunter/eventforwarding/client.go](../../internal/pkg/hunter/eventforwarding/client.go) | `d29894577d2bb157bcaf836f41b3954efe61b26b` |
| Assigned omission and later enable | [internal/pkg/hunter/eventforwarding/sink.go](../../internal/pkg/hunter/eventforwarding/sink.go) | `cb534f6dc81d947c05c0872ea7be384ced79f50d` |

<a id="hc-26-upstream-owner"></a>

## HC-26 follow-up — Shared upstream destination owner

HC-26 remains **partial**. A version-1 root checkpoint now retains destination,
pinned authority and access across all upstream child sessions, restart and
retirement. An exclusive root owner precedes child recovery and sender startup.
Legacy metadata is inspected read-only before root publication; recovered child
blocks are inherited. All routes use shared ordinary admission and custody gates,
so new sessions cannot bypass a block and an uncertain/replaced root cannot write
child receipt or loss state.

The reserved first-sorted guard directory makes the established older loader
refuse its invalid event-spool manifest before opening canonical producer
directories. Guard/checkpoint/sidecar loss or inconsistent bootstrap refuses
instead of silently enabling. Root and hashed node directories require private
securestore permissions. The [ownership contract](../design/upstream-destination-access.md)
documents layout, upgrade, downgrade, exact-loss and enable boundaries.

| Boundary | Executed regression examples | Observed result |
| --- | --- | --- |
| Root lifetime, restart, binding and stale enable | [`TestDestinationOwnerEmptyRootRestartCASAndExclusion`, `TestDestinationOwnerEmptyRootBindingRefusalPreservesBytes`](../../internal/pkg/processor/upstream/destination_owner_integration_test.go) | Full upstream race suite, three repetitions: passed (15.075s). |
| Actual authenticated replay and new sessions | [`TestDestinationOwnerBlockedNewProducerRetainsLossAndRestartsBeforeSend`, `TestDestinationOwnerRecoveredPayloadWaitsForAuthenticatedExplicitEnable`](../../internal/pkg/processor/upstream/destination_owner_integration_test.go) | Same executed suite: passed through real TLS, preserving exact retained payload. The explicit enable call still supplies the caller's authorization contract. |
| Missing authority, symlinks and wrong namespace | [`TestDestinationOwnerMissingCheckpointAndGuardCannotDefaultEnable`, `TestDestinationOwnerLegacySessionSymlinkRefusesBeforeRootPublication`, `TestDestinationOwnerNewSessionSymlinkCannotMutateOutsideSpool`, `TestDestinationOwnerMovedRootFreezesLossCustodyMutation`](../../internal/pkg/processor/upstream/destination_owner_integration_test.go) | Same executed suite: passed; byte-preserving refusal and custody mutation checks cover review findings. |
| Publication outcomes and older loader fence | [`TestDestinationOwnerPublicationOutcomes`, `TestDestinationOwnerGuardAndLifetimeLock`](../../internal/pkg/processor/upstream/destination_owner_test.go) | Same full suite: passed. Guard test exercises the established first-directory/child-open path; no older executable was run. |
| Read-only legacy preflight | [`TestPreflightDestinationReturnsRecoveredBlockWithoutRepair`, `TestPreflightDestinationLegacyAndDrainedPolicy`](../../internal/pkg/hunter/eventspool/preflight_test.go) | Full event-spool race suite, three repetitions: passed (7.985s). |

Full ordinary processor races pass (19.984s); shared forwarding and spool races
also pass three repetitions. Updated private-directory fixtures preserve policy,
subscription, exact-loss and ACK assertions; producer-directory counts exclude
only the explicit guard. Manual checks pass 47 tests, German and Catalan each
cover all 6,551 messages, and all three editions build with affected prose verified.
Command intent, authenticated failure classification and successful-open hooks,
earlier producer assignment gates and purge remain open. Event wire/schema and
receipt inputs are unchanged. Privileged live capture and CUDA remain **not-run**.

Final `make test`, `make build-matrix verify-no-li` and affected LI races pass.
The latter cover all hunter packages, upstream, full processor and hunt/process/
tap commands; qualification uses the committed event schema through the overlay.

| Artifact | Path | Git blob |
| --- | --- | --- |
| Shared root authority | [internal/pkg/processor/upstream/destination_owner.go](../../internal/pkg/processor/upstream/destination_owner.go) | `182f4deea79c3acebfee58a94557dc58f5aa2d01` |
| Route lifetime and enable | [internal/pkg/processor/upstream/event_router.go](../../internal/pkg/processor/upstream/event_router.go) | `7ac3b2f2feac01826392fbed59b053bdc24a2fc9` |
| Read-only preflight | [internal/pkg/hunter/eventspool/preflight.go](../../internal/pkg/hunter/eventspool/preflight.go) | `4372e3fcdc751aaf837dc8f9bfb6c68768132643` |
| Shared production/custody callbacks | [internal/pkg/hunter/eventforwarding/client.go](../../internal/pkg/hunter/eventforwarding/client.go) | `30b0d53f8ebcc91a60d7bd80ea529f392b97363a` |
| Assigned-event gate | [internal/pkg/hunter/eventforwarding/sink.go](../../internal/pkg/hunter/eventforwarding/sink.go) | `c097fa0b6c1d86a60ec85bd7bda93363c21ba765` |


<a id="hc-26-upstream-intent"></a>

### HC-26 follow-up: upstream event intent and authenticated decisions

HC-26 remains **partial**. Process/tap upstream event controls now retain explicit
flag/environment/file presence independently of the enabled default. Explicit
controls require a bound event upstream and persistent root. A block is committed
before children start; an explicit enable request belongs only to the exact
startup block and succeeds only after the current generation verifies the actual
stream's TLS chain, pinned leaf SPKI, logical receiver and accepted Open. Complete
recovered-route publication is serialized before callbacks, including with an
already connected manager. New blocks cannot renew an earlier enable request.

Only verified same-stream Send/Recv `Unauthenticated` or `PermissionDenied` errors
carry rejection proof. Pre-header failures, untrusted/mismatched binding, arbitrary
statuses, callbacks and independent RPCs cannot borrow it. Current-generation
rejection cancels the generation, persists a bounded block reason and requests
reconnect after that attempt. Send EOF is not proof: the sole canceled receive
owner preserves an actual observed terminal rejection behind buffered controls
and joins before return. The initial bound Open EOF drain also starts only after
cancellation; unbound Open EOF does not acquire an extra proof read.

Joined blocked-retention workers continue without connection or accepted Open.
Exact loss commits precede payload deletion. Full loss ledgers and failed or
uncertain publication preserve retained payload. Cleanup-only errors retry;
compound/storage errors retain a terminal route fault, stop admission, account
later assigned omissions and surface through flush, close and retirement.

| Evidence | Executed result |
| --- | --- |
| Real TLS omission/explicit enable, fresh operator block, stale Open, pre-header versus verified rejection, later rejection and two-child connected recovery | Full upstream race suite, three repetitions: passed (32.861s). |
| Real TLS accepted-Open stall with configured expiry and no new production | Same full suite passed; isolated retention race, three repetitions: passed (4.107s). Exact loss, zero ordinary offer, joined shutdown and reopen recovery asserted. |
| Manual-clock offline expiry, full loss ledger, journal failure, cleanup retry, mixed errors and terminal route accounting | Focused runtime/retention races, three repetitions: passed (8.284s). |
| Verified stream proof and Send EOF with buffered controls, single receive ownership, local/independent error isolation | Full forwarding race suite, three repetitions: passed (5.801s); focused proof/EOF races passed (1.845s). Peer-state unit fixtures supplement the actual gRPC/TLS integration cases. |
| Command/config/default presence and constructor refusal before stores | Affected command, cmdutil and intent race suites passed. Ordinary and LI help contracts include the new flag. |

Independent review found and resolved incomplete recovered-route publication,
background-fault loss accounting, mixed cleanup classification and buffered
terminal-status preservation. No new event wire fields, receipt inputs,
dependencies or performance gates are introduced. Hunter/raw command and
connection integration, earlier producer assignment admission and administrative
purge remain open; the broad phase-8 tasks are not checked off by these tests.
CUDA and privileged live capture remain **not-run**.

| Artifact | Path | Git blob |
| --- | --- | --- |
| Operator intent | [internal/pkg/destinationaccess/intent.go](../../internal/pkg/destinationaccess/intent.go) | `7d13f5b9191033fa0920a37e6be410aca3c01680` |
| Typed presence resolution | [internal/pkg/cmdutil/destination_access.go](../../internal/pkg/cmdutil/destination_access.go) | `f0e48f9d97ff12aa4f3edc2eda1d221412bef399` |
| Processor construction | [internal/pkg/processor/processor.go](../../internal/pkg/processor/processor.go) | `0af3509f2571f166c829ad16b6081267adb501ef` |
| Shared runtime and maintenance | [internal/pkg/processor/upstream/event_router.go](../../internal/pkg/processor/upstream/event_router.go) | `e2892ca27d51cfaf4cd3af5adce95ff16f16c4c0` |
| Verified rejection provenance | [internal/pkg/hunter/eventforwarding/authenticated_rejection.go](../../internal/pkg/hunter/eventforwarding/authenticated_rejection.go) | `379addf67b69ab4add7b9e0e72914df6d45fd652` |
| Stream cancellation and EOF handling | [internal/pkg/hunter/eventforwarding/client.go](../../internal/pkg/hunter/eventforwarding/client.go) | `02f993d24de4fd430852a7c1e27b575d87a39db1` |
| Actual TLS lifecycle regressions | [internal/pkg/processor/upstream/destination_intent_integration_test.go](../../internal/pkg/processor/upstream/destination_intent_integration_test.go) | `5344a3190f0798a43fccee286cb966f16c81d543` |
| Storage-fault and retention regressions | [internal/pkg/processor/upstream/destination_retention_test.go](../../internal/pkg/processor/upstream/destination_retention_test.go) | `b72f717ae9746b9467d213e603f85412abde5ed3` |


Final `make test` passes all-tag integration and the dedicated LI suites.
`make build-matrix verify-no-li` passes supported non-CUDA builds, compilation,
vet and LI exclusion. Final affected `all,li` races pass all hunter packages,
processor (156.530s), upstream (11.555s), hunt/process/tap commands, cmdutil and
destinationaccess. Qualification uses the committed event schema through the
two-file overlay; source-inspection tests run without `-trimpath`. Existing API
drafts remain untouched. Manual checks pass 47 tests, both translations cover all
6,555 current messages, and all three editions build with affected prose verified.
Generated manual output is cleaned. These checks do not complete the remaining
hunter/raw, earlier-production or purge work.


<a id="hc-26-hunter-intent"></a>

### HC-26 follow-up: hunter event access and production identity

HC-26 remains **partial**. Hunter event access now retains explicit flag,
environment and file presence independently of the enabled default. Explicit
controls require a configured processor, bound destination, verified mTLS and
persistent spool. Operator blocks commit before analysis starts. Only the exact
startup block can be cleared after verified accepted Open, under current
connection-generation, forwarder and complete producer-policy ownership. A later
block cannot renew that intent. Sealed same-stream rejection commits its bounded
reason before setup exit or disconnect.

Spool policy and storage health are checked under one lock. Stale authentication
callbacks return state-changed before inspecting replacement storage faults.
The private hunter dispatcher assigns new delivery identities under the same
spool lock as destination blocking, including for asynchronous runtime expiry and
finalization. Unassigned blocked work consumes no identity; an assigned prefix
retains exact omission accounting. Producer storage failures stay terminal even
if the spool independently recovers.

A joined maintenance worker enforces blocked age retention without connection
setup or accepted Open. Exact loss commits before deletion; bounded loss capacity
and storage failures preserve custody. Cleanup-only errors retry, while mixed
hard faults stop the owner. The worker joins before runtime/dispatcher/spool close.

| Evidence | Executed result and scope |
| --- | --- |
| `TestHunterEventAccess*` | Seven groups passed race ×3 (2.505s): actual mTLS accepted Open, restart omission/explicit enable, immutable target, authenticated rejection/reconnect, stale policy, disconnected exact expiry/join, cleanup classification and terminal maintenance fault. Owner callbacks run through the real forwarding client; manager-generation ownership is tested separately. |
| `TestEventAccess*` in connection | Eight groups passed race ×3 (1.333s); full connection race suite passed (3.520s). Preparation precedes authentication, accepted hook respects setup, rejection settles before exit, stale generation/producer cannot mutate, and local or unverified statuses cannot borrow proof. |
| `TestEventDestinationProduction*` | Full-package focused races passed ×3 (1.283s), including a controlled clock with the actual asynchronous expiry worker, every dispatcher assignment entry, sticky fault, exhaustion, and exact assigned-prefix loss. |
| `TestProductionAdmission*`; `TestRetiredAccessCallbacksDoNotReportReplacementStorageFault` | Focused races passed ×3 (1.041s). Block/assignment serialization, full-policy comparison, failed block latch, and exact stale-versus-current Closed/Uncertain/Checkpoint errors asserted. |
| Full affected `all,li` races | Passed hunt, cmdutil and all hunter packages. After the atomic policy/status correction, hunter (47.526s), eventspool (6.550s) and upstream (14.436s) races passed again. |
| Legacy raw readiness parser and reopened custody | `TestLegacySignedReadinessReplayDoesNotClearDestinationBlock` passed race ×3 (1.036s); actual compatibility parser accepts replay of the original signed readiness for the same retained identity, while block/custody stay intact. This fixture does not authenticate a hostile relay. |

The [fresh raw authentication design](../design/raw-destination-authentication.md)
records the necessary nonce-bound authority statement, authenticated origin or
delegation and relay behavior. Its RPC, wire messages and raw connection/config
integration remain **unimplemented**. Existing readiness is not a fresh grant;
no raw re-enable flag is exposed. Administrative purge and broad phase-8
qualification remain open. No receipt signing input or event/raw wire schema
changes in this increment.

| Artifact | Path | Git blob |
| --- | --- | --- |
| Hunter access owner | [internal/pkg/hunter/event_destination_access.go](../../internal/pkg/hunter/event_destination_access.go) | `a3a5e187426dc4abef67967df4feb4bf41ba18e2` |
| Private producer gate | [internal/pkg/hunter/event_destination_production.go](../../internal/pkg/hunter/event_destination_production.go) | `8a20d55d4393063d9c8b387d1e2fbba7600147a5` |
| Atomic spool policy/access operations | [internal/pkg/hunter/eventspool/destination_access.go](../../internal/pkg/hunter/eventspool/destination_access.go) | `2908338fe79c9eb59041c9adec8deb159b75def6` |
| Connection decision ownership | [internal/pkg/hunter/connection/manager.go](../../internal/pkg/hunter/connection/manager.go) | `00da50c51e7e69cc4098245607e580638d01150d` |
| Hunter construction and lifecycle | [internal/pkg/hunter/hunter.go](../../internal/pkg/hunter/hunter.go) | `368ec62754a970b4fcc19b376678eb05955895a4` |
| Command presence wiring | [cmd/hunt/common_config.go](../../cmd/hunt/common_config.go) | `977804749883b48b6f1d379bd91a0f2e54558988` |
| Actual TLS access regressions | [internal/pkg/hunter/event_destination_access_test.go](../../internal/pkg/hunter/event_destination_access_test.go) | `a7339398dd5e65c1a3ac397636f56eeff50c3c0f` |
| Production identity regressions | [internal/pkg/hunter/event_destination_production_test.go](../../internal/pkg/hunter/event_destination_production_test.go) | `78963395ff465815774a51b626617416b6f7dc18` |
| Raw readiness replay regression | [internal/pkg/hunter/packetforwarding/readiness_replay_test.go](../../internal/pkg/hunter/packetforwarding/readiness_replay_test.go) | `87d9a24dbfe164a945a064d9bd4dd43765060e8b` |

Required `make test` (all-tag integration plus dedicated LI) and supported
non-CUDA `make build-matrix verify-no-li` pass against the committed event schema.
Manual checks pass 47 tests; all three editions build, with German and Catalan
each covering all 6,563 current messages. Affected ordinary/LI CLI contracts pass.
Generated manual output is removed. CUDA and privileged live capture remain
**not-run**. These checks qualify this increment, not the remaining broad
phase-8 requirements.


<a id="hc-26-raw-authentication"></a>

### HC-26 follow-up: fresh raw authentication protocol foundation

HC-26 remains **partial**. The additive
`ReliablePacketService.AuthenticateDestination` RPC carries a fresh 32-byte nonce
and complete raw identity, destination and ACK scope. New statements sign exact
version, identity, nonce, decision and configured authority under
`lippycat/raw-destination-authentication/v1` with its terminating zero byte.
Existing packet opens, custody/retirement receipts, their signing input and
legacy signature vectors are unchanged. Request/response limits and strict
shape/version/unknown-field checks bound control work.

The hunter client returns an immutable verified decision only for its private
request/response snapshots and current uncanceled call. A zero value, unsigned
RPC status, replayed statement or compatibility readiness supplies no proof. The
receiver authenticates the mTLS origin or delegated relay and pins its exact
packet-mode registration during local signing. Relay forwarding preserves all
signed inputs and opaque output, changes only routing identity, bounds the call
and rechecks local registration and selected upstream generation before return.
No authentication call creates custody or a producer session.

The receiver issues grants only. Signed denial issuance still needs an
independently authenticated origin permission/revocation source. Bad delegation,
missing registration and temporary route/policy failures stay unsigned; a relay
cannot obtain a signed denial for an arbitrary victim. The wire/crypto/client
contracts support verification of both denial decisions without claiming an
implemented receiver policy for issuing them.

| Evidence | Executed result and scope |
| --- | --- |
| Crypto binding, replay/substitution, bounds, canonical encoding, separate domains and existing vectors | Full packetreceipt race suite ×3 passed (2.322s); Ed25519, P-256 and RSA-2048 exercised. Generated unimplemented-service fixture confirms unsupported RPC behavior, not arbitrary old-binary interoperability. |
| Client challenge, typed proof and auth role | Focused client/auth races ×3 passed (1.075s / 1.015s). Fresh nonce, old nonce rejection, full identity, unsigned statuses, zero proof, request isolation, cancellation and message limits asserted. |
| Actual mTLS direct and relay-to-authority request | Processor focused races ×3 passed (1.298s). Verified signed grant, victim/forged-origin refusal with no statement, no custody file/counter changes, and local registration replacement while authority proof is outstanding. |
| Registration pins and opaque upstream route | Focused races ×3 passed hunter/downstream (1.028s each), upstream (1.064s); replacement, cancellation, size limit, unsupported peer and unchanged forwarded fields asserted. |
| Required integration/build qualification | `make test` and supported non-CUDA `make build-matrix verify-no-li` passed against the committed event schema. |
| Affected `all,li` races | Passed packetreceipt, auth, hunter raw client, processor (199.969s), hunter/downstream registrations and upstream. |

Raw startup intent, current generation/pass/stream/identity CAS, protocol and
capture quiescence, independent blocked retention, command controls and
administrative purge remain open. The new RPC is not yet invoked by raw hunter
connection setup. No raw re-enable flag is exposed. CUDA, privileged live capture
and arbitrary external peers remain **not-run**. Manual content is unchanged.

The targeted event-binding audit also leaves physical capture-epoch wire
projection open. Existing full-policy destination/SPKI comparisons and immutable
namespace binding remain credited.

| Artifact | Path | Git blob |
| --- | --- | --- |
| Additive raw data schema | [api/proto/data.proto](../../api/proto/data.proto) | `be2326b3474739db362cb0279637c96e9651e7dc` |
| Generated data messages | [api/gen/data/data.pb.go](../../api/gen/data/data.pb.go) | `630c54ff7f8482c68272d72c49d92f54e724b8a1` |
| Generated service | [api/gen/data/data_grpc.pb.go](../../api/gen/data/data_grpc.pb.go) | `2e6cbbca5f2a5ad92ce32b235b1dc45d4f71fe87` |
| Authority signing and validation | [internal/pkg/packetreceipt/destination_authentication.go](../../internal/pkg/packetreceipt/destination_authentication.go) | `a4243b946ce7efe718e600658c3813fa0d2e3862` |
| Immutable client decision | [internal/pkg/hunter/packetforwarding/destination_authentication.go](../../internal/pkg/hunter/packetforwarding/destination_authentication.go) | `7ecbe298475e764ce9ed6f2e70e54bdca2792b63` |
| Final receiver and relay admission | [internal/pkg/processor/raw_destination_authentication.go](../../internal/pkg/processor/raw_destination_authentication.go) | `e2c8704009003ee9f8c5c2643e8d2e6e5e6f7d74` |
| Hunter registration pin | [internal/pkg/processor/hunter/raw_destination_authentication.go](../../internal/pkg/processor/hunter/raw_destination_authentication.go) | `c62199747e3814c9f52ac37a14bcbfacdfbf159f` |
| Relay registration pin | [internal/pkg/processor/downstream/raw_destination_authentication.go](../../internal/pkg/processor/downstream/raw_destination_authentication.go) | `9ae84909663ea0d2af4174903b68ac55b520093f` |
| Selected upstream route | [internal/pkg/processor/upstream/raw_destination_authentication.go](../../internal/pkg/processor/upstream/raw_destination_authentication.go) | `d18da84cab64f05539eafe50c4140ceff9304646` |
| RPC role authorization | [internal/pkg/auth/interceptor.go](../../internal/pkg/auth/interceptor.go) | `1a7b88b9f02e05755a594c3b40b5735425f0b625` |
| Unchanged custody signing | [internal/pkg/packetreceipt/receipt.go](../../internal/pkg/packetreceipt/receipt.go) | `49c2ba116675c324413a4682855603c8d4cd4377` |
| Unchanged legacy vectors | [internal/pkg/packetreceipt/testdata/signature_vectors.json](../../internal/pkg/packetreceipt/testdata/signature_vectors.json) | `dd016d76cb5732bb2143196077a138944f4bc573` |


<a id="hc-26-raw-owner"></a>

### HC-26 follow-up: raw access ownership and disconnected retention

HC-26 remains **partial**. Optional raw connection hooks now capture an attempt
before readiness, authenticate after validated readiness without ownership locks,
and publish only while the exact connection generation/context, packet pass and
transport owner are pinned. Initial setup, finite replacement and sealed retry
use the same boundary. Setup and transport snapshots survive delayed-worker
cleanup. A denial cancels its exact payload pass before rejection publication;
ordinary errors and invalid reasons cannot invoke a rejection callback. The hook
caller must supply fresh cryptographic verification and spool identity/state CAS.

The current hunter runtime leaves the hook unset. This increment does not claim
end-to-end raw destination controls, RPC binding, startup enable intent or source
quiescence. Native factories and the separate HTTP constructor need lazy initial
activation before concrete capability reconciliation and producer creation. No
raw re-enable flag is exposed. Signed denial issuance still requires an
independently authenticated origin permission/revocation source.

Raw spool block/check/enable operations compare the complete retained identity
before mutable storage faults. Independent blocked-retention maintenance runs
without an accepted stream or new packet and joins before spool close. Expiry
uses the existing configured limits and exact-loss checkpoint-before-delete
ordering. Cleanup-only failures retry; failed/uncertain publication and exhausted
loss capacity preserve custody. Expiry supplies no destination ACK.

| Evidence | Executed result and scope |
| --- | --- |
| Full raw identity CAS, storage faults and bounded expiry | Full packetspool race ×3 passed (1.737s). Each identity field, stale epoch, failed block latch, closed/uncertain state, checkpoint and unlink failure, and exact-loss capacity preservation asserted. |
| Connection setup and publication owners | Focused raw hook race ×3 passed (1.380s); full connection race passed (3.506s). Initial/replacement/sealed-retry hook calls, readiness order, late setup, callback errors and both in-flight grant/denial replacement asserted. Hook callbacks are supplied by fixtures; this is not runtime RPC integration evidence. |
| Retention without receiver or packet activity | Worker races ×3 passed ordinary/LI (1.970s/1.964s). Blocked restart expires exactly, stop joins storage work, and capacity failure cancels without changing custody. Real Hunter.Start with no ready endpoint passes race ×3 (1.427s). |
| Final affected ordinary/LI race suites | Passed hunter (38.008s), connection (3.541s), raw client (2.166s) and packetspool (1.332s). |
| Required final-source integration/build qualification | `make test` passes all-tag integration and dedicated LI suites; supported non-CUDA `make build-matrix verify-no-li` passes compilation, vet and LI exclusion. Scoped independent custody/locking review finds no actionable issue. |

No schema, signing input, dependency or manual content changes are introduced.
CUDA and privileged live capture remain **not-run**. Broad phase-8 requirements
and administrative purge remain open.

| Artifact | Path | Git blob |
| --- | --- | --- |
| Connection access owner | [internal/pkg/hunter/connection/raw_destination_access.go](../../internal/pkg/hunter/connection/raw_destination_access.go) | `b6918d26127331f40b661b27a1e73ad6754ec3aa` |
| Readiness/setup lifecycle | [internal/pkg/hunter/connection/manager.go](../../internal/pkg/hunter/connection/manager.go) | `ac061f1e9beed5b7b5467f4c614e0bf9f56af497` |
| Finite replacement | [internal/pkg/hunter/connection/packet_pass.go](../../internal/pkg/hunter/connection/packet_pass.go) | `a2a6082dc7de6d6a4cde77d99983db7ad5698a7a` |
| Sealed retry | [internal/pkg/hunter/connection/packet_retry.go](../../internal/pkg/hunter/connection/packet_retry.go) | `3642ad3dd38e3a47f1e9a6081c1a0609ae695e9f` |
| Spool identity and retention boundary | [internal/pkg/packetspool/destination_access.go](../../internal/pkg/packetspool/destination_access.go) | `f917d910ac38b6d996a1743d5e08c513bd874d06` |
| Independent retention worker | [internal/pkg/hunter/packet_destination_maintenance.go](../../internal/pkg/hunter/packet_destination_maintenance.go) | `fdc8cb3c6133fa91990b78d1d3b1c40f87ba96ce` |
| Run-owned maintenance join | [internal/pkg/hunter/hunter.go](../../internal/pkg/hunter/hunter.go) | `bd631f975783c460d42afe0fedd111d79f0a7680` |
| Outstanding proof and setup regressions | [internal/pkg/hunter/connection/raw_destination_access_test.go](../../internal/pkg/hunter/connection/raw_destination_access_test.go) | `efb9fd9f51477c9a89f6ec6082d7a090a56fbea1` |
| Storage publication regressions | [internal/pkg/packetspool/raw_destination_owner_test.go](../../internal/pkg/packetspool/raw_destination_owner_test.go) | `2e3022ef2e001d3ece54979a8800b1a02671b33e` |
| Retention ownership regressions | [internal/pkg/hunter/packet_destination_maintenance_test.go](../../internal/pkg/hunter/packet_destination_maintenance_test.go) | `0d68ebfdefad588ee771c15278445234314aee2f` |
| Actual hunter startup retention | [internal/pkg/hunter/packet_destination_maintenance_integration_test.go](../../internal/pkg/hunter/packet_destination_maintenance_integration_test.go) | `0a51795d30803abc40c8df588c97ca9c1f5b13aa` |


<a id="hc-26-raw-startup"></a>

### HC-26 follow-up: raw hunter startup and production access

HC-26 remains **partial**. Raw hunter construction now recovers its access owner
before native factories. Explicit startup intent can target one saved block and
complete producer identity; omission, replacement epochs and later blocks never
renew that target. The runtime supplies the fresh challenge hook on initial,
finite-replacement and sealed-retry transports. Unsigned failures and old-peer
compatibility cannot clear a saved block or publish a rejection.

Blocked native pass and typed HTTP constructors stay dormant. After fresh
explicit enable, bounded setup constructs analysis, installs matching, confirms
its configured catalog against the concrete path, validates EOF and creates the
producer. Setup cancellation is checked again before publication. A narrower
concrete catalog stops startup instead of renewing registration. Deferred native
and HTTP owners retain the run lifetime after successful setup.

Full-identity raw block publication closes production admission before attempting
the durable checkpoint. Input cancellation is nonblocking under the spool lock.
Source activation, restart and endpoint refresh recheck admission; refused
records cannot advance observation or enter native processing. Unassigned
blocked work consumes no raw sequence or transport-loss record. Failed access
publication stops the run; stale callbacks cannot stop a successor. Capture
readiness observes a block without clearing historical capture identity or
mutating health. Independent retention and valid custody receipts retain their
previous contracts.

| Evidence | Executed result and scope |
| --- | --- |
| Startup intent and fresh authority binding | Focused owner/config races pass ordinary ×3 (1.144s); hunter-tag pure preflight races pass (1.061s). Actual signed unary RPC fixtures verify explicit enable/omission, nonce freshness, state and epoch replacement, unsupported peer handling and denial latch. Invalid configuration precedes providers and stores. |
| Native lazy activation | Ordinary and LI races ×3 pass (1.052s/1.066s): zero blocked construction, matcher before worker start, idempotent activation, unpublished cleanup, successful setup lifetime and joined rearm. |
| Capture source admission | Ordinary and LI races ×3 pass (1.045s/1.034s). Initial live/offline denial precedes source setup, publication recheck catches a concurrent block, RequestStop does not wait on the lifecycle lock, and denied restart/endpoint refresh cannot reopen input. |
| Local readiness and cancellation | Connection readiness races ×3 pass (1.435s). Actual registration/probe ordering precedes local setup, which precedes policy/forwarding; bounded failed setup joins before successor registration. Capability-validation cancellation races ×3 pass ordinary/LI (1.043s/1.039s) with no producer/readiness publication. Typed HTTP setup lifetime races ×3 pass with LI (1.031s). |
| Actual direct processor mTLS startup | Startup/mismatch races ×3 pass (2.144s): explicit enable activates once after fresh grant, omission and explicit block stay dormant, pre-receiver retention progresses, full identity remains unchanged, HTTP construction defers, and a narrower native catalog stops startup with no producer or capture. |
| Synthetic signed-denial mTLS lifecycle | Combined startup/denial races ×3 pass (2.530s). Nonce-bound denial cancels/joins input while control retries remain live, reports inactive capture, refuses queued native work and preserves raw bytes/identity/sequence through store reopen. This peer is a test issuer, not production processor authorization policy. |
| Raw admission and failed storage publication | Full packetspool races ×3 pass (1.745s), including same-owner stop before checkpoint failure and no stale stop. Production admission races ×3 pass (1.031s), and post-admission terminal storage/blocked-logger races ×3 pass (4.182s). |
| Required final-source qualification | `make test` passes all-tag integration and dedicated LI suites. Supported non-CUDA `make build-matrix verify-no-li` passes compilation, vet and LI exclusion. Full hunter packages, packetspool and hunt command pass `all,li` races (hunter 38.274s, connection 3.682s, hunt 5.891s). Scoped independent review finds no remaining actionable issue. |

Public raw command presence resolution and operator/manual documentation remain
open. No raw re-enable flag is exposed. Full hunter–relay–authority lifecycle
qualification, an independently authenticated denial issuer, administrative
purge and the broader phase-8 rows remain open. The actual processor still
issues grants only. No schema, signing input, dependency or manual content is
changed. CUDA and privileged live capture remain **not-run**.

| Artifact | Path | Git blob |
| --- | --- | --- |
| Raw lifetime owner and callbacks | [internal/pkg/hunter/packet_destination_access.go](../../internal/pkg/hunter/packet_destination_access.go) | `1d35399011585fb58d2540dbe9e4ed0b0e5076b5` |
| Deferred production setup | [internal/pkg/hunter/packet_startup.go](../../internal/pkg/hunter/packet_startup.go) | `90f9d5778948b9167d49d82f4ae9797e9294c5d0` |
| Hunter construction and start | [internal/pkg/hunter/hunter.go](../../internal/pkg/hunter/hunter.go) | `31eb0a54b256fcc32462aa4fbdc5977ee5f6212e` |
| Native pass ownership | [internal/pkg/hunter/capture_protocol_pass.go](../../internal/pkg/hunter/capture_protocol_pass.go) | `5ab16bad881c7e2330e8c3a5d8c54c117c29b24e` |
| Typed HTTP construction/lifetime | [internal/pkg/hunter/filter_capabilities.go](../../internal/pkg/hunter/filter_capabilities.go) | `40794be63405bf9a9a072f59a4f4b26f24649304` |
| Connection local setup ordering | [internal/pkg/hunter/connection/manager.go](../../internal/pkg/hunter/connection/manager.go) | `7135e964ac93aa45c21dbfb238a33df3b0cae445` |
| Source admission and cancellation | [internal/pkg/hunter/capture/manager.go](../../internal/pkg/hunter/capture/manager.go) | `5d16a6eeb6cd7600e5fc03b976adf4f190e29085` |
| Native processing admission | [internal/pkg/hunter/forwarding/manager.go](../../internal/pkg/hunter/forwarding/manager.go) | `053977c860db324a17ed7e8163d223ff805b0654` |
| Raw sink admission | [internal/pkg/hunter/reliable_packets.go](../../internal/pkg/hunter/reliable_packets.go) | `8faa8e246ec15f42d9196124dc89bbe08402402e` |
| Read-only capture readiness | [internal/pkg/hunter/offline_lifecycle.go](../../internal/pkg/hunter/offline_lifecycle.go) | `ce53fd6cd83720e4be11225e2ce332f084e152d2` |
| Block admission CAS | [internal/pkg/packetspool/destination_access.go](../../internal/pkg/packetspool/destination_access.go) | `f7f46cecbd0ff43fac01824d2450f5f6c0616813` |
| Owned stream identity snapshot | [internal/pkg/hunter/packetforwarding/destination_authentication.go](../../internal/pkg/hunter/packetforwarding/destination_authentication.go) | `8915317bb0eefd1a3379b305f159f968d02d3861` |
| Pure access preflight | [internal/pkg/hunter/security.go](../../internal/pkg/hunter/security.go) | `7c59fbc6d0cbdb10b159b8cb0c089d4f1df2d473` |
| Actual mTLS startup evidence | [internal/pkg/hunter/packet_destination_startup_integration_test.go](../../internal/pkg/hunter/packet_destination_startup_integration_test.go) | `cbd863d92dd5f6a14b38342f4e4fbb8990dfc7fe` |
| Synthetic signed denial evidence | [internal/pkg/hunter/packet_destination_denial_integration_test.go](../../internal/pkg/hunter/packet_destination_denial_integration_test.go) | `d3c79ba79b76861364cef3ea97ef56a4ec5c4b82` |
| Capability-boundary cancellation evidence | [internal/pkg/hunter/packet_startup_test.go](../../internal/pkg/hunter/packet_startup_test.go) | `571e61eb0a709edba6428a7247e3e95db2433803` |
| Bounded setup ordering evidence | [internal/pkg/hunter/connection/packet_access_ready_test.go](../../internal/pkg/hunter/connection/packet_access_ready_test.go) | `e794e4ea66699913902a3a8703da972e1659c31c` |


<a id="hc-26-controls-relay"></a>

### HC-26 follow-up: public controls and real relayed authentication

HC-26 remains **partial**. Raw command intent is wired through the common
configuration to the existing runtime. `--destination-access`, exact
`LIPPYCAT_HUNTER_DESTINATION_ACCESS` and selected-file
`hunter.destination_access` resolve before the implicit default. Selected-file
mode and presence are retained together as parsed fixed-key states; later Viper
merges cannot manufacture administrative enable intent. This protection also
covers hunter, processor and tap event controls. Explicit flag/environment
selection still overrides malformed lower values. Direct programmatic
`ReadConfig` compatibility is outside the selected-file provenance guarantee.

Actual mTLS Hunter.Start→relay→authority tests qualify explicit fresh enable and
central custody receipt, omitted intent, relay-key forgery, old-nonce replay,
unsigned permission/authentication errors, old peers, malformed proof and origin
registration replacement. The authority and relay have distinct CA-valid keys.
Negative tests observe the next fresh client attempt before cancellation, then
join the hunter and reopen the store to compare full identity, block, sequence
and original retained bytes. No negative case creates authority custody.

The original phase-8 re-enable, legacy-upgrade verification and directory-ownership
requirements are now checked against full storage recovery suites and operator
references in all three manual editions. Event binding refuses ambiguous
unbound backlog without repair; empty/drained state upgrades through a versioned
checkpoint. Faults before/after publication preserve the recoverable owner.
Raw access extensions and event access versions retain their downgrade fences.

| Evidence | Executed result and scope |
| --- | --- |
| Public intent and early validation | Full cmdutil race passes (1.179s); all/hunter command races pass (5.400s/5.283s). Strict precedence/types, omission, inherited protocol projection, early side-effect rejection, opposing Viper overrides, absent/invalid source states and snapshot replacement/reload are covered. |
| Real relay grant and untrusted reply handling | Focused actual hunter topology and origin/delegation ownership regressions pass race ×3 (3.971s). Client rejection barriers, zero negative authority custody and exact reopened spool state are asserted. |
| Store upgrade and ownership | Full raw/event spool races pass ×3 (1.940s/6.504s), including legacy ambiguity, publication/cleanup faults, exact custody, exclusive ownership and sticky format fences. |
| Operator/manual references | `make manual-check` passes its 47 tests; DE/CA each translate 6578/6578 current messages. `make manual` builds EN/DE/CA and its edition invariant checker passes. Rendered text and both new anchors are verified across four affected pages in every edition. |
| Required final-source qualification | `make test` passes all-tag integration and dedicated LI suites. Supported non-CUDA `make build-matrix verify-no-li` passes compilation, vet and LI exclusion. Full affected `all,li` races pass cmdutil, hunt/process/tap, all hunter packages, processor/upstream and packetspool (hunter 41.254s, processor 193.801s). |
| Independent configuration review | No actionable issue remains after the selected-source fix; public command propagation, preflight ordering and shared event compatibility are reviewed. |

The current processor still issues signed grants only. An independently
authenticated permission or revocation source for signed denials, administrative
purge, the event physical-capture-epoch wire projection and broader lifecycle
qualification remain open. No wire or signing format changes are introduced.
CUDA and privileged live capture remain **not-run**.

| Artifact | Path | Git blob |
| --- | --- | --- |
| Inherited command controls | [cmd/hunt/hunt.go](../../cmd/hunt/hunt.go) | `00ba93939f29fc7562f2a0370408bdbb34fed44b` |
| Owned common configuration | [cmd/hunt/common_config.go](../../cmd/hunt/common_config.go) | `3a9afb9bff5272af8504fff759daac4654cc4c82` |
| Parsed access-source snapshots | [internal/pkg/cmdutil/destination_access.go](../../internal/pkg/cmdutil/destination_access.go) | `80797ad0f029e6f4024368544a14964caf72d288` |
| Selected-file metadata lifetime | [internal/pkg/cmdutil/config_presence.go](../../internal/pkg/cmdutil/config_presence.go) | `11971c02f14b0369657b82cc5b77c53786cd4d53` |
| Access mode/presence regressions | [internal/pkg/cmdutil/destination_access_test.go](../../internal/pkg/cmdutil/destination_access_test.go) | `a568be05bb1f4f6c56ad32cfb96a86a79ca28243` |
| Raw strict resolver regressions | [internal/pkg/cmdutil/packet_destination_access_test.go](../../internal/pkg/cmdutil/packet_destination_access_test.go) | `a025306fcb29eadc6508c4658c90701b30b95b8b` |
| Protocol and preflight regressions | [cmd/hunt/packet_destination_config_test.go](../../cmd/hunt/packet_destination_config_test.go) | `1a72b1fc7590e84019b9d7aac81d070e1b404d8f` |
| Actual relayed hunter qualification | [internal/pkg/processor/raw_destination_hunter_relay_integration_test.go](../../internal/pkg/processor/raw_destination_hunter_relay_integration_test.go) | `c0dea3c28b2054d7f705c0653fd020824b20073f` |


<a id="hc-26-purge"></a>

### HC-26 follow-up: offline administrative purge

HC-26 remains **partial**. Existing raw sender, bound hunter event and complete
processor/tap upstream event stores now support offline purge through
`lc rm packet-spool` and `lc rm event-spool` (with `--upstream-root` for the
complete upstream root). Commands refuse missing, uninitialized, foreign and
actively owned stores. They require the original source/destination authority,
protection and encryption keys where applicable. Bound event policy is validated
before recovery can repair or clean up files. Administration disables age expiry
so it cannot hide payload removal behind an implicit retention transition.

Each valid purge closes production admission and commits a fresh operator block
with exact normalized omission coverage before payload deletion. Empty purges
also invalidate earlier enable callbacks. Full owner/access/frontier comparison
precedes mutable storage faults. Existing losses and confirmations, producer
identities, assigned highwaters, keys and receipt authority are preserved. Raw
metadata records the sender-local `purged` reason; event losses retain their
existing typed exact-range and count-only accounting. Neither operation invents
ACKs or producer/event identifiers. Final configured loss bounds and checked
accounting apply before removal.

Administrative event writes use descriptor-rooted ownership, regular-file and
inode checks. Symlinks, directory replacement, foreign ownership and hardlinked
journals are refused before writes. Upstream purge acquires all existing children
before publishing its root block, then commits each child's loss independently.
Cancellation and partial failure retain the blocked root, completed transactions
and remaining custody for retry; there is no cross-directory atomic transaction.
Uncertain publication deletes nothing. Known committed cleanup errors preserve
loss evidence and support retry without duplicate loss accounting.

| Evidence                                     | Executed result and scope                                                                                                                                                                                                                                                                                            |
| -------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Raw purge and recovery                       | Full packetspool race ×3 passes (1.877s), including private/encrypted owners, complete CAS, normalized bounds, overflow, publication outcomes, cleanup failure, preserved confirmation and stale-enable fencing.                                                                                                     |
| Bound event purge and administrative opening | Full eventspool race ×3 passes (6.231s), including complete policy/frontier CAS, exact gapped and count-only loss union, final unit/byte bounds, publication/cleanup outcomes, missing/foreign/legacy/live-owner refusal and anchored path/hardlink protection.                                                      |
| Public commands                              | CLI-tag command race ×3 passes (1.079s), including actual private/encrypted raw and event stores, source refusal before recovery, root delegation, ancestor ownership refusal, canceled/missing input and strict unsigned resource flags.                                                                            |
| Upstream root                                | Focused ordinary/LI races ×3 pass (1.794s/1.748s), covering independent child identities, no fabricated gaps, all-owner exclusion, canceled partial progress and retry, missing/foreign/hash/symlink refusal and path replacement. Full affected LI race passes upstream (11.935s).                                  |
| Actual receiver custody                      | New real mTLS raw purge/restart regression passes race ×3 (1.148s). A signed exact loss receipt settles retained custody after restart while capture/native activation stays dormant; reopened sender and receiver checkpoints preserve original identity/block and record no payload.                               |
| Existing control safety                      | Raw/event restart and admitted-receipt tests, fresh-request signature substitution tests, bare-status rejection, verified event stream admission and actual mTLS upstream rejection classification jointly cover the original block/control verification row. A production denial issuer remains outside this claim. |
| Operator/manual references                   | `make manual-check` passes 47 tests; DE/CA each translate 6629/6629 current messages. `make manual` builds all three editions; rendered command tables, defaults, text and links are verified.                                                                                                                       |
| Affected LI-enabled races                    | Full cmd/rm, all hunter packages, packetspool and processor/upstream pass; hunter 41.638s, eventspool 3.739s and packetspool 1.486s.                                                                                                                                                                                 |
| Required final-source qualification          | `make test` passes all-tag integration and dedicated LI suites. Supported non-CUDA `make build-matrix verify-no-li` passes compilation, vet and LI exclusion. Scoped command/storage and verification-row reviews find no remaining actionable issue.                                                                |

The original administrative purge implementation row and combined
block/control/purge verification row are now complete. Broader failover recovery,
production-stop lifecycle qualification, independently authorized denial issuance
and the event physical-capture-epoch wire projection remain open. No wire schema,
signature input or dependency changes are introduced. CUDA and privileged live
capture remain **not-run**.

| Artifact                          | Path                                                                                                                         | Git blob                                   |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------ |
| Offline public commands           | [cmd/rm/spool.go](../../cmd/rm/spool.go)                                                                                     | `9a8ec6352f1910fd3cc31ee21a2682b99a8d95bf` |
| Command regressions               | [cmd/rm/spool_test.go](../../cmd/rm/spool_test.go)                                                                           | `3957419647d1294cb6d9134708d94a0105da934f` |
| Existing raw store opener         | [internal/pkg/packetspool/administration.go](../../internal/pkg/packetspool/administration.go)                               | `28a6ea69d5ec1e632438dcdca5ce7f3fb3e0ac6b` |
| Raw purge transaction             | [internal/pkg/packetspool/purge.go](../../internal/pkg/packetspool/purge.go)                                                 | `9e027222e469ec09073a5ae8469a4691586f1fa6` |
| Raw purge fault evidence          | [internal/pkg/packetspool/purge_test.go](../../internal/pkg/packetspool/purge_test.go)                                       | `1e943f2cdb8bd68ddb38cb9917c972f3895a1c5f` |
| Anchored bound event opening      | [internal/pkg/hunter/eventspool/administration.go](../../internal/pkg/hunter/eventspool/administration.go)                   | `d7b798ecf44f788625bc29700e8ee56d6fa356a9` |
| Event opening regressions         | [internal/pkg/hunter/eventspool/administration_test.go](../../internal/pkg/hunter/eventspool/administration_test.go)         | `52649dfd36af98275ec2a8223746e25638864688` |
| Event recovery and owner lifetime | [internal/pkg/hunter/eventspool/spool.go](../../internal/pkg/hunter/eventspool/spool.go)                                     | `5fc4e7ab7bdfb1fe13f6e4e4121cba456a7f0871` |
| Event purge transaction           | [internal/pkg/hunter/eventspool/purge.go](../../internal/pkg/hunter/eventspool/purge.go)                                     | `6e399850e8bf8e797a9be9d47a3b807b95f6088d` |
| Event purge fault evidence        | [internal/pkg/hunter/eventspool/purge_test.go](../../internal/pkg/hunter/eventspool/purge_test.go)                           | `fb3d40e9412f46b073bc515312fe361792e0ab41` |
| Complete upstream root operation  | [internal/pkg/processor/upstream/event_spool_purge.go](../../internal/pkg/processor/upstream/event_spool_purge.go)           | `4080a9db1b6a4a25b57e8f544a32c0ec03882412` |
| Root partial-progress evidence    | [internal/pkg/processor/upstream/event_spool_purge_test.go](../../internal/pkg/processor/upstream/event_spool_purge_test.go) | `de5b9724b35fc274c332a14f47578f90e1784e7a` |
| Actual mTLS purge settlement      | [internal/pkg/hunter/packet_purge_integration_test.go](../../internal/pkg/hunter/packet_purge_integration_test.go)           | `25ede6c24f4d0f63283b242d83595a38e214dab6` |


<a id="hc-26-lifecycle"></a>

### HC-26 follow-up: blocked failover and restart lifetimes

HC-26 remains **partial**. Combined actual lifetimes now verify the original
production-stop and failover recovery rows, with the existing storage, admission,
crypto and receipt suites. Runtime implementation and wire/signing formats are
unchanged. The earlier access-wiring follow-up is now checked against its
implemented hunter raw/events and processor/tap upstream event owners.

| Evidence                             | Executed result and scope                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Raw actual transport and lifetime    | Ordinary/LI focused races pass ×3 (2.001s/2.101s). One actual mTLS processor/custody store is reached through two independent TCP fault routes. Omitted saved block survives fallback and joined reopen; fresh explicit startup grant replays exact custody. Sticky backup then active-route failover preserve native owner/matcher/producer/capture epoch. The native callback carries actual selection proof. New block plus fresh grant cannot renew consumed intent; a drained fourth input is refused before native/sequence. Reopened sender frontier3 and receiver PCAP prove exact three originals, timestamps, order and EOF. |
| Hunter event actual failover/restart | Focused race ×3 passes (1.574s). Real queue/analysis/reliable processor WAL and ACK-only gate retain original event custody. Failover preserves physical capture epoch; omitted restart preserves exact batch/session/policy/block with a new local epoch. Consumer drain + dispatcher flush prove blocked input does not advance event/batch identity. Explicit fresh enable replays original wire ID/time and actual ACK drains it; later reblock survives completed reconnect/Open. Joined receiver assertions prevent cancellation from hiding ordinary delivery.                                                                  |
| Processor/tap upstream mirror        | Focused race ×3 passes (15.763s). Actual mTLS registration/Open, explicit relay-origin delegation, real callback processor, receiver WAL and loss service are exercised. Post-ACCEPTED retirement and next same-producer Open join the omitted-intent callback before saved-block assertions. Explicit enable drains original custody. A later blocked omission receives an observed actual independent loss receipt; reopen retains ordinary offered1/retired1, loss-offered2 and pure-loss carrier2 with unchanged full policy/source/session/ranges. The receipt does not invent a cumulative payload ACK.                          |
| Foreign retained-store refusal       | Focused race ×3 passes (1.317s). Raw `New` rejects changed source/destination/receipt scope; event `Start` rejects changed destination/pin, for omitted/enabled/blocked intent. Complete filename/mode/byte snapshots survive. Original binding reopens under exclusive ownership and alone collects cleanup-eligible evidence.                                                                                                                                                                                                                                                                                                        |
| Scoped review                        | No remaining actionable issue after correcting fixture comparison of random generations and adding a client-consumption retry barrier. Existing gates, admitted receipts, crypto substitution and storage publication/restart suites cover the complementary owner boundaries.                                                                                                                                                                                                                                                                                                                                                         |
| Required final-source checks         | `make test` passes all-tag integration and dedicated LI suites. Supported non-CUDA `make build-matrix verify-no-li` passes compilation, vet and LI exclusion. Full affected `all,li` races pass all hunter packages, packetspool and processor/upstream (upstream 16.138s).                                                                                                                                                                                                                                                                                                                                                            |

The original phase-8 production-stop and failover verification rows, plus the
stale command/runtime wiring follow-up, are complete. The binding/physical-epoch
and authenticated-revocation rows remain open: committed event wire messages do
not project general physical capture epoch, the analysis fingerprint remains
analysis-only with binding checked separately, and the raw receiver still issues
grants only. Synthetic signed denial fixtures establish client handling, not a
production permission/revocation registry.

Capture devices use generated file input and queue injection. Raw fault endpoints
terminate at one receiver store; independent raw-store failover is not claimed.
Separate event receivers preserve delivery identity without claiming global
exactly-once analysis across independent WALs. NIC/CUDA operation remains
**not-run**. No dependencies or manual content change in this increment.

| Artifact                       | Path                                                                                                                                                         | Git blob                                   |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------ |
| Foreign store recovery refusal | [internal/pkg/hunter/destination_recovery_integration_test.go](../../internal/pkg/hunter/destination_recovery_integration_test.go)                           | `10e99dde49c2bd30df596df16c8dc6f83cfc42d6` |
| Raw actual endpoint lifetime   | [internal/pkg/hunter/packet_destination_failover_integration_test.go](../../internal/pkg/hunter/packet_destination_failover_integration_test.go)             | `a8db1ffcf188239070f3ac2525f2f1c176f9e577` |
| Hunter event actual lifetime   | [internal/pkg/hunter/event_destination_failover_integration_test.go](../../internal/pkg/hunter/event_destination_failover_integration_test.go)               | `b603cc75c82d11cfb7a0b8d5875bacf8f87d032e` |
| Upstream event actual lifetime | [internal/pkg/processor/upstream/destination_lifecycle_integration_test.go](../../internal/pkg/processor/upstream/destination_lifecycle_integration_test.go) | `4043f1a10f7615c63200c6b1d88631a0bc1fac4e` |

<a id="hc-19-reader-bounds"></a>

### HC-19 follow-up: standalone mail reader ownership

HC-19 remains **partial**. Standalone SMTP, IMAP and POP3 factories now use a
session owner that reserves reader queues, copied chunks/ranges, parser state,
metadata, literals and opt-in previews before allocation. Multiprotocol capture
shares one owner across all three protocols and both directions. Parser and reader
pins keep a retired session charged through buffered input and external handoff.
Refusing a direction or parser fences the affected generation; admission never
evicts another session. Saturating refusal counters measure analysis attempts,
not exact packet or event delivery loss.

Strict `email.reader.max_sessions`, `email.reader.max_bytes` and
`email.reader.max_session_bytes` settings default to 1000 sessions, 67108864 bytes
and 8388608 bytes per session. Exact `LIPPYCAT_EMAIL_READER_*` environment values
override YAML; explicit zero, malformed types and overflow fail before capture or
output setup. Byte limits measure owned backing and descriptors, not RSS.

Standalone assembly contexts now separate physical source, capture epoch, input
file/argument/interface, encapsulation and policy generation. A fixed-size context
carries observation time independently of physical capture time and retains no
packet or ancillary backing. Replay input lacking known observation progress is
refused for TCP analysis with a pass-level counter; raw PCAP output remains
independent. Native assembler pages retain their separate page limits. Dormant
legacy tracker APIs, every downstream consumer and producer-wide aggregate page
bytes are outside this reader budget. The broad mail ownership and command/event
integration plan rows remain open.

Implementation: [reader_resource.go](../../internal/pkg/email/reader_resource.go),
[reader_connection.go](../../internal/pkg/email/reader_connection.go),
[assembly_context.go](../../internal/pkg/email/assembly_context.go),
[reader_resource_config.go](../../internal/pkg/email/reader_resource_config.go),
and [core.go](../../internal/pkg/email/core.go).

Focused regressions cover shared protocol/session limits, exact byte boundaries,
detached pins, blocked callbacks through EOF, literal and queue allocation refusal,
reverse-direction failure, source/VLAN/epoch/policy isolation, wide and known-zero
timestamps, strict ingress and startup ordering. See
[reader_resource_test.go](../../internal/pkg/email/reader_resource_test.go),
[assembly_context_test.go](../../internal/pkg/email/assembly_context_test.go),
[reader_resource_config_test.go](../../internal/pkg/email/reader_resource_config_test.go),
and [reader_resource_preflight_test.go](../../internal/pkg/email/reader_resource_preflight_test.go).

<a id="hc-20-tcp-idle"></a>

### HC-20 follow-up: expiry before TCP parser reuse

HC-20 remains **partial**. Each valid captured record advances the selected
observation domain and retires idle TCP parser generations before protocol lookup
or feed. Inclusive deadlines apply to queued pages, active connections and retained
closed utility streams. Existing strict-before assembler methods preserve their
behavior. Backward observations cannot revive authority behind the expiry
high-water, including progress already advanced by live maintenance.

Transported whole-batch, native packet and envelope paths now reject late SMTP
DATA completion at or after the idle deadline. Existing physical event timestamps,
live/replay domain separation and non-TCP batch semantics remain intact. Connection
summaries still expire during existing batch/idle maintenance; this increment does
not qualify TCP connection-summary splitting before every record.

The analysis revision advances to `network-observations-v7`. Previous-version
pending events retain their policy and bytes and are refused under the new
fingerprint; drained storage can rotate. No wire/event schema changes are made.

Implementation: [runtime.go](../../internal/pkg/eventanalysis/runtime.go),
[tcpassembly.go](../../internal/pkg/reassembly/tcpassembly.go),
[reassembly.go](../../internal/pkg/capture/reassembly.go), and
[eventconfig/config.go](../../internal/pkg/eventconfig/config.go).
Regression pointers:
[smtp_idle_expiry_test.go](../../internal/pkg/eventanalysis/smtp_idle_expiry_test.go),
[inclusive_expiry_test.go](../../internal/pkg/reassembly/inclusive_expiry_test.go),
[reassembly_inclusive_expiry_test.go](../../internal/pkg/capture/reassembly_inclusive_expiry_test.go),
and [event_policy_recovery_test.go](../../internal/pkg/hunter/event_policy_recovery_test.go).

Qualification for both follow-ups: focused boundary/lifecycle and clock races pass
three repetitions. Actual repeated protocol replay passes ordinary and LI races,
preserving exact packets, capture timestamps and per-pass results. Full `all,li`
races pass email, sniff, event analysis and hunter; capture, reassembly, pipeline
and eventconfig LI races also pass. Fingerprint/recovery races qualify v6 pending
refusal, preserved data and drained rotation to v7. `make test` passes the all-tag
suite, integration and dedicated LI packages. `make build-matrix verify-no-li`
passes supported non-CUDA builds, vet and LI exclusion. `make manual-check manual`
passes all editions with 6,632 current messages translated. The existing
gettext/mdBook version warning is nonfatal. Hardware capture, CUDA and every
protocol/output/restart cross-product are not qualified by these fixtures.

<a id="hc-15-record-expiry"></a>

### HC-15/HC-20/HC-21 follow-up: validated per-record observation expiry

These findings remain **partial**. The earlier TCP-parser-only expiry increment
is extended to the event runtime's connection summaries, inventory and protocol
association/evidence owners. Before any valid record performs identity, connection
or protocol lookup, the selected domain advances and existing owners expire.
This also applies between records in one transported batch. The existing final
batch sweeps and live maintenance timer remain intact.

Packet-derived flow facts and identity normalization validate before supplied
native observation progress can expire other state. Invalid future records do
not mutate capture/expiry frontiers, identity cache or retained connections.
Explicit source-progress APIs still represent independently trusted valid source
progress. Capture ordering and watcher retirement use separate clocks; identity
expiry uses the selected effective frontier without rewriting physical event time.

After expiry, a valid backward observation may create separately bounded partial
state. It cannot refresh the retired connection, regain DHCP/NTP correlation or
combine retired bilateral inventory evidence. Conntrack and identity TTLs remain
independent: distinct connection summaries may retain a UID while that cache's
configured lifetime survives. UID source scoping is still open.

DNS tunneling analysis now refuses already-expired observations before state
allocation, eviction, source evidence, debounce or notice creation. It preserves
the configured strict/inclusive boundary and stateless entropy, clears stale
scores and returns an explicit stale decision. Real runtime regressions retain
all three physical DNS observations while excluding the stale notice and keeping
the next fresh notice's evidence to one query/source.

Implementation: [runtime.go](../../internal/pkg/eventanalysis/runtime.go),
[native.go](../../internal/pkg/eventanalysis/native.go), and
[tunneling.go](../../internal/pkg/dns/tunneling.go).
Focused regressions:
[observation_expiry_test.go](../../internal/pkg/eventanalysis/observation_expiry_test.go),
[network_preuse_expiry_test.go](../../internal/pkg/eventanalysis/network_preuse_expiry_test.go),
[inventory_preuse_expiry_test.go](../../internal/pkg/eventanalysis/inventory_preuse_expiry_test.go),
[dns_preuse_expiry_test.go](../../internal/pkg/eventanalysis/dns_preuse_expiry_test.go),
and [tunneling_stale_evidence_test.go](../../internal/pkg/dns/tunneling_stale_evidence_test.go).

The previous whole-batch summary fixture is deliberately replaced by exact
separate packet counts, physical timestamps and zero-duration partial summaries;
UID expectations still follow the independently configured cache TTL. Baselines
reproduce old same-batch connection merging, stale DHCP/NTP and inventory reuse,
malformed native future-progress mutation, and expired tunneling notice recreation.
The analysis revision advances to `network-observations-v8`; previous v7 pending
policy/data preservation, refusal and settled rotation are qualified separately.
No schema or wire revision is changed.

Per-record retirement now traverses existing bounded owners. No throughput or
CPU/RSS target is imposed, and the previous hot-path cost is not claimed unchanged.
The full all-owner offline/high-water task, source-scoped UIDs and every native
protocol/output/restart combination remain open.

Qualification: focused clock/connection and real DNS notice races pass three
repetitions. DHCP/NTP/inventory regressions pass ordinary and LI races. Full
ordinary/LI event-analysis races pass; the final affected LI suites pass DNS,
event analysis, hunter and processor (processor 184.010s). Revision/recovery races
verify v7 pending policy/data preservation and refusal, then rotation after drain.
`make test` passes all-tag tests, integration and dedicated LI packages.
`make build-matrix verify-no-li` passes supported non-CUDA compilation, vet and LI
exclusion. All manual editions pass checks/build with 6,633 current messages
translated. The existing gettext/mdBook version warning is nonfatal. These
fixtures do not qualify live NIC/CUDA hardware or every protocol/output/restart
combination.


<a id="hc-20-source-uids"></a>

### HC-10/HC-20 follow-up: source-scoped event flow identities

These findings remain **partial**. The event runtime now keys cached flow UIDs
by the same canonical observed-source projection used for native TCP namespaces.
It preserves supplied producer/session/epoch, file argument/section/interface,
IP version, known-zero distinctions and ordered VLAN/VXLAN/ESP facts. Physical
interfaces remain separate unless an explicit observation domain groups mirrors.
Mirror equivalence does not rewrite physical event provenance or change
conntrack's existing physical summary keys. Community ID remains tuple-based.

The cache retains a fixed-size private digest per key, with an explicit
scoped/unscoped discriminator. Existing callers retain the legacy namespace;
even the all-zero scoped digest cannot collide with it. All sources and clock
domains share the existing aggregate capacity and LRU. Selected-domain expiry,
identity TTL and physical event timestamps keep their existing behavior.
Legacy EOF flushes summaries while retaining cached identity; explicit domain
closure retires only that domain, and runtime reset creates a fresh cache.

Explicit producer-session fallbacks now reach event analysis through native
envelopes and processor ordinary, duplicate-ledger, native and prepared entry
points. An authoritative session already present in immutable observation scope
wins over a fallback; transport reconnect does not replace captured identity.
Missing sessions stay unavailable. Retained fallback text is validated, cloned
and charged to native analysis retention. The fallback is used only in the local analysis namespace; existing event
producers still assign public delivery identity. No event or wire schema changes
are introduced.

Invalid source identifiers continue to permit stateless protocol observations.
They retain tuple-only Community ID with an empty UID and cannot look up,
refresh or admit an identity-cache entry. This increment does not change their
existing observation-clock behavior or claim to qualify every source admission
boundary. Raw scalar observation-domain import and additional stripped-tunnel
prefix propagation remain outside this increment; explicitly supplied immutable
scope facts are preserved.

The independently configured identity-cache and connection-summary lifetimes
still differ. Cache eviction or earlier UID expiry can create a later application
UID while an existing summary retains its initial UID. The broad identity and
all-owner propagation rows remain open; this increment does not qualify every
fragment, detector, SIP, RADIUS, mail or media consumer.

Implementation: [flowid.go](../../internal/pkg/flowid/flowid.go),
[runtime.go](../../internal/pkg/eventanalysis/runtime.go),
[tcp_reassembly.go](../../internal/pkg/eventanalysis/tcp_reassembly.go),
[native.go](../../internal/pkg/eventanalysis/native.go), and
[protocol_events.go](../../internal/pkg/processor/protocol_events.go).
Regressions: [scope_test.go](../../internal/pkg/flowid/scope_test.go),
[uid_scope_test.go](../../internal/pkg/eventanalysis/uid_scope_test.go),
[producer_session_test.go](../../internal/pkg/eventanalysis/producer_session_test.go),
and [producer_session_events_test.go](../../internal/pkg/processor/producer_session_events_test.go).

Analysis revision `network-observations-v9` distinguishes the new UID behavior.
Pending previous-revision records require their original profile to drain;
recovery tests preserve v8 policy/data, refuse incompatible pending records and
permit rotation after drain. No throughput, latency, CPU/RSS or soak target is
introduced.

Qualification: the pre-fix runtime reproduces cross-source UID reuse. Focused UID
and unchanged ICMP regressions pass races three repetitions, including supplied
scope variants, tunnel endpoints, mirror sharing, reverse tuples, protocol/conn
UID agreement, invalid-source cache refusal and EOF/domain/reset lifetimes. Full
event-analysis races pass ordinary (9.114s) and LI (9.400s). Final affected LI
races pass flowid, eventconfig, hunter (40.101s) and processor (154.535s). Producer
session and v8 recovery regressions also pass focused LI races.

`make test` passes all-tag tests, integration (119.911s) and dedicated LI suites.
`make build-matrix verify-no-li` passes supported non-CUDA builds, vet and LI
exclusion. `make manual-check manual` passes all editions with 6,634 current
messages translated. The existing gettext/mdBook version warning is nonfatal.
Independent review found no remaining concrete source issue. The initial EOF
integration regression was corrected without weakening its existing ICMP fixture.
No live NIC/CUDA or complete protocol/output/restart matrix is qualified.


<a id="hc-20-domain-import"></a>

### HC-10/HC-20 follow-up: import explicitly known packet domains

These findings remain **partial**. Ordinary transported captures already carry
typed observation-domain facts through packet/envelope adapters. Common event
ingress now imports an explicitly known scalar domain when immutable source
scope has no domain, preserving the rest of that scope. Known zero is retained;
an unavailable scalar domain does not become known zero. A domain already
present in supplied scope remains authoritative.

The imported fact reaches the existing canonical source projection for flow
UIDs, associations, connection summaries and native TCP namespaces. Same-domain
mirror equivalence retains its existing policy and physical provenance remains
unchanged. This does not add packet-selection authority, change admission of
gRPC envelopes to the native API, or import route, filter or ordering fields as
source identity. No new registry, resource limit or wire/event schema is added.

The v9 source-UID follow-up's scalar-domain gap is closed by this increment.
Additional stripped-tunnel-prefix propagation, cache/connection/parser UID
lifetime alignment and the broad all-owner identity rows remain open. The
analysis revision advances to `network-observations-v10`; pending v9 records
retain their policy/data and require the original profile to drain before
rotation.

Implementation: [runtime.go](../../internal/pkg/eventanalysis/runtime.go).
The [domain import regressions](../../internal/pkg/eventanalysis/observation_domain_import_test.go)
exercise real NTP request/reply association, DNS UID/connection accounting,
immutable fact preservation and split TLS reconstruction through ordinary raw
packets, a real gRPC adapter round trip and permitted native live envelopes.
Same-domain, mirror and typed-override controls retain their expected behavior.
The pre-fix runtime reproduces false NTP association, collapsed UIDs and
cross-domain TLS prefix reuse.

Qualification: focused domain-import races pass three repetitions. Full event
analysis races pass ordinary (10.262s) and LI (8.583s), including native gRPC
admission rejection without clock, cache, connection or event mutation. Focused
LI recovery/fingerprint tests preserve and refuse pending v9 records, then permit
drained rotation to v10. Independent review found no concrete remaining issue.
`make test` passes all-tag tests, integration (118.793s) and dedicated LI suites.
`make build-matrix verify-no-li` passes supported non-CUDA builds, vet and LI
exclusion. Every manual edition passes checks/build with 6,635 current messages
translated; the existing gettext/mdBook version warning is nonfatal. No live
NIC/CUDA or full protocol/output/restart matrix qualification is claimed.


<a id="hc-20-active-uids"></a>

### HC-10/HC-20 follow-up: active connection and parser UID ownership

These findings remain **partial**. Active connection summaries and native TCP
generations now retain their established UID independently of reuse-cache
capacity or TTL. Connection ownership uses a fixed-size canonical scope, normalized
tuple and clock domain. Explicit mirror summaries retain their physical keys
while sharing a reference-counted identity group. The index never exceeds the
configured connection capacity; expiry, eviction, selected-domain close and full
close release every reference. A lookup is a nonmutating snapshot, not a lease;
the runtime serializes lookup/use with observation and retirement. Legacy tracker
callers retain their existing behavior.

Native parser identity is copied at admission and retained in the existing bounded
generation/context. Completion explicitly uses that snapshot after the active map
entry is removed. Both stream directions, close-delimited HTTP and SSH EOF keep
the original identity. Exact identity string lengths are charged to native and
context reservations, descriptors are included in existing size accounting, and
identity text is released after completion callbacks before workspace uncharge.
No unbounded identity history, new cap or pinned cache entry is added.

Ingress prefers connection ownership, then applicable native ownership, then the
scoped reuse cache. Native lookup preserves the actual parser's raw source
namespace even when the public node falls back to a logical capture source.
Metadata-only compatibility supports normalized IPv4-mapped spellings as tuple
labels without granting framing, selection or inventory evidence. Byte-backed
TCP still requires exact directed endpoints and the existing native generation
classifier; snapshots do not create, refresh, retire or deliver streams.

A new bare SYN follows the existing retransmission/late-handshake/replacement
classifier. Old protocol completion still emits its saved identity, while a
superseded native owner cannot label or query current connection service/proof
state. Scoped service/proof APIs also compare UID and Community ID with the
current physical summary. This matters when a successor can reuse the same cache
UID; UID equality alone is insufficient to establish native generation ownership.
Ordinary EOF completion and matching SYN retransmissions keep valid own-summary
service updates.

After the last summary/parser owner retires, the configured cache TTL/LRU again
governs reuse. An unexpired cache entry may intentionally supply the same UID to
a later generation. Selected clock domains, physical timestamps, independent
connection/parser timeouts, legacy EOF cache retention and explicit domain/reset
retirement remain unchanged. No new producer/public delivery identity, event
schema or wire format is introduced. Analysis revision `network-observations-v11`
requires pending v10 records to drain under their original profile before rotation.

Implementation: [identity.go](../../internal/pkg/conntrack/identity.go),
[tracker.go](../../internal/pkg/conntrack/tracker.go),
[runtime.go](../../internal/pkg/eventanalysis/runtime.go),
[tcp_reassembly.go](../../internal/pkg/eventanalysis/tcp_reassembly.go),
[ssh_reassembly.go](../../internal/pkg/eventanalysis/ssh_reassembly.go), and
[tcpassembly.go](../../internal/pkg/reassembly/tcpassembly.go).
Regressions: [identity_test.go](../../internal/pkg/conntrack/identity_test.go),
[connection_identity_test.go](../../internal/pkg/eventanalysis/connection_identity_test.go),
[parser_identity_test.go](../../internal/pkg/eventanalysis/parser_identity_test.go),
and [generation_snapshot_test.go](../../internal/pkg/reassembly/generation_snapshot_test.go).

The earlier cache/active-owner alignment gap is closed for this event runtime.
Broad all-owner source propagation, detector/SIP/media identity and every
protocol/output/restart combination remain open. No throughput, latency, CPU/RSS
or soak acceptance target is introduced.

Qualification: baseline overlays reproduce direct UID drift under cache pressure
and expiry, mirror drift, close-delimited HTTP/SSH EOF drift, normalized metadata
alias lookup misses, and actual IPv6-mapped endpoint lookup misses. A separate
pre-guard baseline reproduces HTTP service relabeling of a same-cache-UID SYN
successor; ordinary EOF and matching retransmission controls remain valid.
Focused connection/generation races pass three repetitions; final parser races
also pass three repetitions. Full final event-analysis races pass ordinary
(10.526s) and LI (10.015s). Scoped stale-completion and concurrent bounded-index
races pass the full conntrack suite.

Final affected LI races pass conntrack (1.158s), native reassembly (1.587s),
capture (26.571s), flowid, eventconfig, hunter (40.262s) and processor (158.440s).
Hunter recovery covers v10 pending-policy/data preservation/refusal and drained
v11 rotation. `make test` passes all-tag tests, integration (124.235s) and
dedicated LI suites. `make build-matrix verify-no-li` passes supported non-CUDA
builds, vet and LI exclusion. Every manual edition passes checks/build with
6,636 current messages translated; the existing gettext/mdBook warning is
nonfatal. Independent final review found no remaining concrete source finding.
No live NIC/CUDA or complete protocol/output/restart matrix qualification is
claimed.

<a id="hc-20-checked-paths"></a>

### HC-10/HC-20 follow-up: checked tunnel paths and cooked file interfaces

These findings remain **partial**. Event analysis now carries checked packet
encapsulation separately from immutable observation scope. The source namespace
includes both components with exact length delimiters. Native TCP generations,
event UID ownership, connection summaries and protocol association keys use that
same source projection. Known-empty paths remain distinct from unavailable paths;
explicit mirror policy does not erase independently checked tunnel facts.

Local observations recover the ordered path from original bytes and their
validated transform recipe, or from visible layers and source-owned stripped-path
stamps. Native envelopes preserve the checked carrier; transported
original-plus-recipe observations reconstruct the same path when the complete
representation is available. Representative-derived bytes and unfinished opaque
envelopes cannot assert a complete original path. Prefix-only validation prevents a path carrier from injecting producer, file, domain or
interface facts. Contradictory path claims are refused before analysis state is
reused. The private path participates in context retention and mark equality;
existing shared connection, parser and identity limits remain in force.

Dedicated event-profile re-decoding retains source-owned ancillary stamps even
when no original record is retained. The envelope snapshots the immutable
ancillary slice at native ingress without allocating another backing array. Its
borrowed accessor never initializes a packet decoder; reset clears the snapshot.
The fixed descriptor follows existing envelope-size accounting. Lazy application
decoding remains behind the profile's admission boundary.

Detector file namespaces separately retain a supplied physical capture-host
interface index, including explicitly known zero. The cooked SLL2 header supplies
that fact independently of PCAPNG interface-description identity. Display labels
remain irrelevant, unknown indices keep their previous namespace, and the shared
file stream/correlation helpers are unchanged. Detector flow/cache/SIP-promotion
state remains under one set of configured limits and the existing clock.

Analysis revision `network-observations-v12` distinguishes the changed event
output. Pending v11 records remain bound to their original profile and must drain
there before rotation; no event schema, packet wire, signing input, storage format,
new setting or dependency changes are introduced. Broad all-owner propagation and
the full protocol/output/restart matrix remain open.

Implementation: [checked_encapsulation.go](../../internal/pkg/eventanalysis/checked_encapsulation.go),
[runtime.go](../../internal/pkg/eventanalysis/runtime.go),
[native.go](../../internal/pkg/eventanalysis/native.go),
[tcp_reassembly.go](../../internal/pkg/eventanalysis/tcp_reassembly.go),
[analysis_retention.go](../../internal/pkg/eventanalysis/analysis_retention.go),
[capture path reconstruction](../../internal/pkg/capture/detector_scope.go), and
[detector namespaces](../../internal/pkg/detector/detector.go).
Regressions: [tunnel_scope_test.go](../../internal/pkg/eventanalysis/tunnel_scope_test.go),
[checked_encapsulation_test.go](../../internal/pkg/eventanalysis/checked_encapsulation_test.go),
[stamped_tunnel_scope_test.go](../../internal/pkg/eventanalysis/stamped_tunnel_scope_test.go),
[native_ancillary_test.go](../../internal/pkg/pipeline/native_ancillary_test.go),
[file_interface_scope_test.go](../../internal/pkg/detector/file_interface_scope_test.go),
and [actual cooked-file hunter selection](../../internal/pkg/hunter/application_cooked_file_detector_test.go).

Baseline checks reproduce six cross-tunnel TLS completion failures (VXLAN and
ESP through direct, native and transported ingress) and three cross-VNI NTP
association failures. Same-path controls pass. Directed ESP security associations
remain separate across reverse traffic; no SPI-only pairing or contributor
identity is invented. The detector baseline reproduces cross-index classification
inheritance through an actual SLL2 PCAP and the real hunter selection path.

Boundary regressions distinguish known-empty/unavailable paths, refuse hidden
source facts and contradictions before observation progress or cache mutation,
check original/effective byte and link agreement, preserve representative and
opaque availability, account retained path text, omit private paths from JSON,
and prevent unknown metadata from borrowing a known-path native owner. A separate
pre-fix baseline reproduces only dedicated/native stamp-only rejection while
general/native and both direct controls pass. Final stamp-path races pass three
repetitions (event analysis 1.482s, pipeline 1.020s). Full event-analysis races
pass ordinary (12.366s) and LI (10.343s); the full pipeline race suite also passes.
Full detector/hunter ordinary races pass (2.204s and 40.097s). Independent final
review found no remaining concrete supported-path finding.

Final affected LI races pass the pipeline and its capture/gRPC adapters and PCAP
sink, capture, eventconfig, hunter (41.503s) and processor (177.403s).
`make build-matrix verify-no-li` passes supported non-CUDA builds, vet and LI
exclusion. Every manual edition passes checks/build with 6,637 current messages
translated; the existing gettext/mdBook version warning remains nonfatal.
No live NIC/CUDA, performance target, fragment-contributor identity or complete
protocol/output/restart matrix qualification is claimed.

The final serialized `make test` passes all-tag tests, integration and dedicated
LI suites. A prior concurrent verification run encountered a transient busy
local integration port; the complete rerun passed after the other network test
processes had ended. No unrelated source changes were required.

<a id="hc-20-dns-evidence"></a>

### HC-10/HC-20 follow-up: native DNS tunneling evidence ownership

These findings remain **partial**. Completed native DNS messages now carry their
validated physical observation scope and independently checked encapsulation
path into hunter and tap packet enrichment. UDP uses its admitted capture context;
TCP uses its framing generation's context, including completions delivered while
another original is being processed. The evidence key preserves both components
without appending capture-policy generation. Framing, correlation and selecting
policy boundaries retain their existing ownership.

One existing tunneling detector retains all sources under its configured global
domain and evidence limits. Repeated messages from one physical source still
accumulate evidence; independent interfaces, files, epochs or checked paths do
not supply each other's counts or scores. Native messages with unavailable or
incomplete source context receive stateless entropy without entering the legacy
empty namespace. Packet-only enrichment uses supplied validated captured facts;
wholly unstamped legacy calls retain their explicit compatibility path. The
legacy metadata-only analyzer API remains available without granting a native
source identity.
A generic transformed original with no retained checked path stamp remains
stateless instead of using its shortened visible path. Recipe-only reconstruction
for arbitrary generic callers is not qualified here; supported native capture
normalization supplies the source-owned stamp.

Borrowed message scopes remain local metadata and are omitted from JSON/YAML.
Detached completion frames account for retained source/path text through their
existing shared ledger. No per-source detector, registry, janitor, resource default
or new dependency is introduced. Existing observation-clock, source-boundary,
scoring and expiry behavior remains owned by the analyzer.

This affects packet enrichment, including forwarded whole-message DNS metadata.
It does not grant selection, create a synthetic original or emit canonical
notices. Canonical DNS events reconstruct validated message metadata independently;
the event runtime's separate scoped detector produces notices. The canonical
analysis revision and stored event policy therefore remain unchanged. No wire,
signing-input or retained-storage format changes are introduced.

Implementation: [analyzer.go](../../internal/pkg/dns/analyzer.go),
[packet_selection.go](../../internal/pkg/dns/packet_selection.go),
[packet_scope.go](../../internal/pkg/dns/packet_scope.go),
[packet_processor.go](../../internal/pkg/dns/packet_processor.go),
[tracker_tcp.go](../../internal/pkg/dns/tracker_tcp.go),
[hunter callback](../../internal/pkg/hunter/dns_selection_hunter.go), and
[tap ownership](../../cmd/tap/dns_capture.go).
Regressions: [analyzer_source_test.go](../../internal/pkg/dns/analyzer_source_test.go),
[packet_message_scope_test.go](../../internal/pkg/dns/packet_message_scope_test.go),
[hunter evidence paths](../../internal/pkg/hunter/dns_evidence_scope_test.go), and
[tap evidence paths](../../cmd/tap/dns_evidence_scope_test.go).

Baselines reproduce merged counts for two actual stamped interfaces, twelve
hunter cross-source cases and three tap cross-file cases. Hunter checks exercise
UDP, split TCP and coalesced TCP against interface, file, epoch and checked VNI
changes, plus same-source and managed-policy-update controls. Tap checks use real
file capture, processor publication and PCAP output for two passes, verifying
per-source counts and unchanged original bytes and times. Whole-message scores
are projected only where complete-message metadata belongs; split contributors
and coalesced originals keep their established metadata behavior.

Core tests cover supplied source facts and known-zero values, ordered VLAN,
VXLAN and ESP paths, global detector limits, source-boundary retirement, stopped
owners, explicit incomplete-context refusal, private JSON/YAML omission and exact
queued-source charge/refund. A real transformed-original regression stays
stateless without its checked stamp and accumulates exactly one query once the
stamp is supplied. The final full DNS race suite passes (2.966s).

Focused hunter/tap races pass three repetitions in ordinary (1.352s, 1.582s) and
LI (1.362s, 2.095s) builds. Full affected LI races pass DNS (3.041s), capture
(35.357s), hunter (40.203s), tap (14.533s) and local source (3.392s). Independent
review found no remaining concrete supported-path issue and confirmed canonical
event policy/output independence.

Final `make test` passes all-tag tests, integration (123.323s) and dedicated LI
suites. Affected LI race tests pass DNS, capture, hunter, tap and local source;
focused hunter/tap races pass three repetitions in ordinary and LI builds.
`make build-matrix verify-no-li` passes supported non-CUDA builds, vet and LI
implementation exclusion. Manual checks and every EN/DE/CA edition build pass,
with all 6,638 current messages translated; the existing gettext/mdBook version
warning remains nonfatal. Tests use an overlay of the committed event API to
preserve unrelated local protobuf drafts. No live NIC/CUDA, performance target
or complete protocol/output/restart matrix qualification is claimed.

<a id="hc-20-native-associations"></a>

## HC-10/HC-19/HC-20/HC-21 follow-up — Native association source isolation

Native mail session, assembler, generation and failure-barrier keys now retain
immutable capture-source facts and a separate independently checked VLAN/tunnel
path. Original-plus-recipe inputs reconstruct that path and verify the effective
view; supplied carriers and existing stripped-path stamps must agree. Explicit
native context with no complete checked path cannot establish framing. Wholly
unstamped legacy input retains its existing compatibility path. Selection-policy
generations, observation clocks, original publication and mirror-domain policy
retain their prior roles.

The existing mail session and aggregate limits account for checked-path text and
the encoded namespace. Native queued contexts reuse the existing session-owned
immutable key rather than retaining a fresh namespace allocation per packet.
Saved capture contexts also release packet ancillary backing while preserving
scalar capture facts. Failure barriers retire only their exact path and policy
lifetime. No per-path store, worker budget or cleanup owner is added.

Actual hunter regressions cover SMTP DATA approval, POP3 multiline completion and
IMAP tagged approval across same versus different checked VNIs. Independent
simultaneous sessions with identical inner tuples and sequence numbers complete
separately. Actual tap tests read physical VXLAN originals through native file
capture for all three protocols over two passes, verify selected PCAP bytes and
times exactly, and assert custody is fully released. The baseline wrongly selected
all three cross-VNI exchanges in both hunter and tap; same-path controls passed.

RADIUS native hunter/tap ingress now supplies a private fixed association
namespace from supplied physical source facts and the independently checked full
path. File argument, section, interface, epoch and known-zero facts remain
separate. Contradictory or explicit incomplete native context cannot seed or
inherit request attribution, while direct matching remains available. Public
capture-source labels and capture-origin authority retain their prior meaning.
The existing correlator owns all sources under its transaction, candidate and
suppression limits, including the fixed namespace charge; no scope strings or
new per-source registry are retained.

Prepared imported-file RADIUS analysis also reconstructs the checked path from
validated original bytes and recipe before advancing its existing replay owner.
Representative bytes do not claim a complete physical path. Replay-owner clocks,
expiry and trust/authority restrictions remain intact. Actual forwarding and
local-source baselines reproduced cross-file-argument inheritance; a prepared
file baseline reproduced cross-VNI request association. Positive same-source/path
controls pass. Canonical RADIUS projection consumes the corrected association:
same-path responses preserve the exact request instance while cross-path replies
remain unassociated.

Canonical RADIUS interpretation therefore advances to analysis revision
`network-observations-v13`. This changes every event profile fingerprint, with
old pending records preserved and refused under the new profile until drained
using their original version/profile. A recovery regression persists a v12
policy, refuses v13 without altering its pending record or saved policy, then
permits rotation after acknowledgement with a fresh producer session. No wire,
signing-input, storage-format, resource-default or dependency change is made.

The DNS query view now aggregates response-time samples only from source-marked
correlated responses. Transaction IDs and display timestamps no longer fabricate
request ownership, including response-first arrival. Domain counts still include
all displayed responses, but uncorrelated responses cannot dilute the validated
RTT mean. The sample count shares the existing domain entry's lifetime; the old
pending/orphan maps are removed. Real serialized/parsed DNS regressions reproduce
false 25 ms RTTs across nodes, interfaces and questions and use actual query
tracker proof for valid 20/40 ms samples and a 30 ms mean.

Implementation: [mail key and owner](../../internal/pkg/email/email_packet_processor.go),
[checked mail prefix](../../internal/pkg/email/mail_checked_prefix.go),
[mail retention](../../internal/pkg/email/tcp_buffer.go),
[RADIUS native context](../../internal/pkg/capture/radius.go),
[RADIUS namespace](../../internal/pkg/radius/association_namespace.go),
[RADIUS correlator](../../internal/pkg/radius/correlator.go),
[prepared RADIUS file ingress](../../internal/pkg/processor/processor_radius.go), and
[DNS display](../../internal/pkg/tui/components/dnsqueriesview.go).
Regressions: [native mail source tests](../../internal/pkg/email/native_checked_prefix_test.go),
[hunter mail paths](../../internal/pkg/hunter/mail_encapsulation_path_test.go),
[tap mail paths](../../cmd/tap/email_encapsulation_path_test.go),
[forwarding RADIUS paths](../../internal/pkg/hunter/forwarding/radius_source_scope_test.go),
[local-source RADIUS paths](../../internal/pkg/processor/source/radius_source_scope_test.go),
[prepared RADIUS canonical projection](../../internal/pkg/processor/processor_radius_path_test.go),
[DNS display proof](../../internal/pkg/tui/components/dns_rtt_proof_test.go), and
[profile recovery](../../internal/pkg/hunter/eventspool/native_association_revision_test.go).

The broader all-owner identity and complete source/output/restart matrix tasks
remain open. These fixtures do not qualify live NIC/CUDA behavior, external
interoperability or performance targets.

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

<a id="hc-21-live-mail-expiry"></a>

## Standalone live mail expiry and bounded mail integration

Standalone live TCP reassembly now retires idle connections before admitting a
packet at the inclusive idle deadline. The selected shard performs retirement
and feed under the same existing mutex. Periodic maintenance and admission share
a fixed observation-time frontier per shard, so an older sampled clock value
cannot move retention backward. Physical capture timestamps, callback context
types, generation freshness and raw packet output retain their existing meaning.
Queued native pages use the selected retention clock as well as connection state.
Replay keeps its capture-observation clock and unknown-time handling. Direct native pool callers without a packet context retain their supplied timestamp fallback; explicit original-time providers remain authoritative.

The actual standalone mail path previously allowed a pending SMTP DATA message,
POP3 RETR response or IMAP literal to finish after the deadline but before a
cleanup tick. The regression drives `processEmailEnvelope`, the checked
multiprotocol factory, real parsers, the running reassembly engine and raw PCAP
output. With maintenance ticks withheld, all three protocols retain valid
just-before-deadline completion and reject stale completion at and after the
deadline. Readers join and retained session/byte ownership returns to zero;
physical packet bytes and timestamps remain exact.

The two broad mail session/cleanup rows are supported by the following combined
evidence. Their scope includes the supported native/standalone mail paths and
canonical SMTP events. POP3 and IMAP canonical event streams remain explicitly
unsupported.

| Requirement                           | Implementation and regression evidence                                                                                                                                                                                                                  |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Scoped sessions and shared admission  | Native `MailSessionKey` and `MailBufferStore`; one multiprotocol reader owner; scoped event TCP generations. Native ownership, assembly-context, shared-session and multiprotocol reader-limit regressions cover independent sources and shared limits. |
| Aggregate and per-session retention   | Native mail reservations and detached leases; standalone `ReaderResourceConfig` reservations for queued/parser/literal/preview backing; shared event reassembly and SMTP application retention. Refusal preserves admitted unrelated work.              |
| Content and contributor bounds        | Native packet/contributor graph limits, reader consumption/handler custody, and canonical SMTP evidence/range/metadata reservations. Resources remain charged through asynchronous and detached ownership.                                              |
| Stale cleanup before reuse            | Native mail and canonical SMTP already enforce inclusive pre-use expiry. Standalone live admission now does too; replay continues to use capture observation time. Legacy tracker workers are canceled and joined.                                      |
| Explicit refusal and terminal release | Native abort/loss diagnostics, reader refusal counters and event retention outcomes preserve their separate units. Parser errors, EOF, cancellation, timeout and shutdown release the existing owners without silent oldest-packet discard.             |

Implementation: [live engine](../../internal/pkg/pipeline/reassembly.go),
[serialized native wrapper](../../internal/pkg/capture/reassembly.go),
[native retention clock](../../internal/pkg/reassembly/tcpassembly.go),
[standalone mail runtime](../../internal/pkg/email/core.go),
[reader resources](../../internal/pkg/email/reader_resource.go), and
[native mail retention](../../internal/pkg/email/tcp_buffer.go).
Regressions: [live reassembly](../../internal/pkg/pipeline/reassembly_live_test.go),
[actual standalone mail expiry](../../internal/pkg/email/standalone_live_expiry_test.go),
[reader resource limits](../../internal/pkg/email/reader_resource_test.go),
[mail ownership](../../internal/pkg/email/email_packet_processor_ownership_test.go), and
[SMTP event expiry](../../internal/pkg/eventanalysis/smtp_idle_expiry_test.go).

Analysis revision remains `network-observations-v13`. Canonical event analysis
uses its own TCP assembler and already expires idle state before reuse; offline
canonical interpretation is unchanged. This correction closes standalone live
reuse between cleanup ticks. No wire, policy fingerprint or retained-storage
format change is introduced. Broader producer-wide accounting, conflict coverage
and complete source/output/restart matrix work remain open.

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

<a id="hc-22-fragment-rejection-reasons"></a>

## Fragment rejection reasons and local display

IPv4 and IPv6 reassembly snapshots now retain a fixed set of primary rejection
counters. Every previously counted rejected attempt increments exactly one
reason in the existing validation/admission order. Malformed input, overlap,
first-header and terminal-bound conflicts, IPv6 invalidation barriers and each
configured quota remain distinct. Conflict checks still precede quota admission;
duplicates, successful completion, expiry and scope retirement keep their prior
units and behavior. Error text and capacity rejection without eviction are
unchanged.

Rejection totals and reasons saturate instead of wrapping, with a sticky
lower-bound marker. One fixed value structure belongs to each existing owner;
no source labels, dynamic reason maps or new retention allowances are introduced.
IPv4 aggregation saturates across distinct capture-domain owners. IPv6 owner and
shared-pool snapshots update once under the existing lock, and telemetry samples
the pool once. Published values cannot mutate source counters. Raw kernel,
interface and capture-buffer loss totals do not include rejection attempts.

The shared capture loop publishes nested `ipv4_rejection_reasons` and
`ipv6_rejection_reasons` in its existing session heartbeats. Local Statistics now
carries IPv6 alongside IPv4, showing datagram outcomes, retained gauges and
nonzero reason counts; saturated rejection counts are explicitly lower bounds.
This preserves their separation from raw packet loss.

Implementation: [reason counters](../../internal/pkg/capture/fragment_rejections.go),
[IPv4 admission](../../internal/pkg/capture/defrag.go),
[IPv6 admission](../../internal/pkg/capture/ipv6defrag.go),
[domain aggregation](../../internal/pkg/capture/admission_scope.go),
[capture heartbeats](../../internal/pkg/capture/capture.go), and
[local Statistics](../../internal/pkg/tui/components/statistics.go).
Regressions exercise [IPv4 reasons](../../internal/pkg/capture/ipv4_rejection_reasons_test.go),
[IPv6 reasons](../../internal/pkg/capture/ipv6_rejection_reasons_test.go),
[saturation and telemetry](../../internal/pkg/capture/fragment_rejections_test.go),
[model propagation](../../internal/pkg/tui/fragment_diagnostics_test.go), and
[actual Statistics rendering](../../internal/pkg/tui/components/fragment_diagnostics_test.go).

The broad fragment configuration/diagnostics row remains open. Hunter offline
capture uses the ordered reader, whose private cursor reassemblers expose no
telemetry callback. Rejection errors propagate, but completion, expiry and reason
snapshots are not published before cursor retirement. See
[ordered hunter capture](../../internal/pkg/hunter/capture/manager.go) and
[private cursor accounting](../../internal/pkg/capture/offline_cursor.go).
Remote hunter heartbeat and batch status also do not carry this breakdown;
broader remote telemetry remains separate work. No eviction mode is added.

Analysis revision remains `network-observations-v13`: these counters do not
change canonical interpretation, selection, authorization, retained formats or
wire negotiation. Configured limits, source scopes and supported admission
policies retain their existing meaning. No dependency or performance gate is
introduced.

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

<a id="hc-22-ordered-fragment-diagnostics"></a>

## Final fragment diagnostics for physical offline passes

Actual source-order, timestamp-ordered and externally sorted readers now retain
one detached final fragment summary. Locator preparation publishes the physical
scan once; replaying that prepared index preserves its summary without counting
normalization again. Each independently bounded IPv4 file owner contributes once
before cleanup erases its state. IPv6 is sampled once from the shared pass pool,
including counters from already retired sections and file arguments.

These are existing reassembler counters, not a census of raw fragmented packets.
Fragments forwarded without reconstruction do not increment reassembly attempts;
decode failures before reassembler admission remain source errors. The final values preserve
fragment-attempt and datagram units, primary rejection reasons and saturating
rejection totals. Retained gauges are zero after reader
retirement; closing a scope never invents idle expiry. Reading diagnostics does
not advance observation time, alter packet selection or change admission. The
existing capture-clock expiry checks still run on valid original records before
BPF, independently of whether a resulting packet reaches a consumer.

The operator log `Offline fragment diagnostics` publishes once for each physical
pass that observes fragments, including partial failure or cancellation. Typed
observers also receive a zero summary for an actual fragment-free scan. Header
validation, failed source-order preflight and failed activation emit none. Other
reader APIs can read an earlier file before a later header fails; their genuine
partial work remains observable. No new source labels, packet contents, retained
maps or wire fields are added.

Hunter completion tokens retain their own final values after a later generation
starts. Native tap exposes the summary with its actual activation epoch and
rejects stale publication. Watch-file carries the physical summary through base
and completed revisions and installs it only with the accepted session/revision;
its Statistics card labels the values as a final global scan, independently of
the current query. Failed unpublished sessions remain observable through the
operator log. Remote heartbeat/batch propagation remains a separate open task.

Implementation: [pass summary](../../internal/pkg/capture/offline_fragment_diagnostics.go),
[cursor retirement](../../internal/pkg/capture/offline_cursor.go),
[source-order runner](../../internal/pkg/capture/offline_source.go),
[ordered runner](../../internal/pkg/capture/snifferstarter.go),
[external sorting](../../internal/pkg/capture/offline_sort.go),
[locator preparation](../../internal/pkg/capture/offline_locator_sort.go),
[hunter generations](../../internal/pkg/hunter/capture/manager.go),
[tap source](../../internal/pkg/processor/source/offline.go), and
[watch revisions](../../internal/pkg/tui/offline_revision.go).

Analysis revision remains `network-observations-v13`. Interpretation, configured
limits, source custody, authorization, expiry, pacing and retained formats keep
their existing meanings. Incoming fragments are rejected at capacity; optional
eviction remains unsupported. No dependency or performance acceptance gate is
introduced.

Regressions exercise [real physical reader contracts](../../internal/pkg/capture/offline_fragment_diagnostics_contract_test.go),
[default structured logging](../../internal/pkg/capture/offline_fragment_logging_test.go),
[hunter completion generations](../../internal/pkg/hunter/capture/offline_fragment_diagnostics_test.go),
[native tap epochs](../../internal/pkg/processor/source/offline_fragment_diagnostics_test.go),
[watch preparation/revisions/publication](../../internal/pkg/tui/offline_fragment_diagnostics_test.go), and
[offline Statistics rendering](../../internal/pkg/tui/components/offline_fragment_diagnostics_test.go).
Mixed IPv4/IPv6 fixtures include duplicates, atomic fragments, incomplete work,
repeated paths and PCAPNG sections. They check before-BPF expiry, fresh passes,
prepared replay silence, real partial reads before later errors, source framing
failure, primary rejection reasons and detached zero-gauge retirement. Active
source-order/ordered cancellation and deterministic post-read sorted/locator
cancellation cover their existing lifecycle boundaries without sleeps.

Supported non-CUDA build partitions, vet and LI implementation exclusion pass.
Manual checks and English, German and Catalan editions pass with all 6,644
current messages translated; the existing gettext/mdBook version warning is
nonfatal. Committed API overlays preserve unrelated local event protobuf drafts.

Independent review finds no change to source error ordering, packet custody,
clock advancement or scope admission. Focused physical-reader contracts pass
ordinary and LI races repeated three times (1.183s and 1.152s). Isolated default
logging passes ordinary and LI races (6.198s and 6.163s). Actual consumer tests
pass normal, ordinary-race and LI-race builds.

The final affected LI race suites pass capture (27.876s), TUI (126.279s),
components (100.978s), hunter capture (6.408s), tap source (6.751s), sniff (3.855s),
hunt (9.676s) and tap (24.511s), including affected TUI subpackages. Production
and test sources remain unchanged during final qualification.

Final serialized `make test` passes all-tag package tests, integration (128.227s)
and dedicated LI suites. The fragment configuration/diagnostics row is checked:
306 plan items are checked and 97 remain open. Optional eviction is not added;
reject-incoming remains the sole supported capacity policy. Broader remote
telemetry and fragment-contributor provenance remain open. No production or test
source changed during final qualification.


<a id="hc-22-remote-fragment-telemetry"></a>

## Remote fragment snapshots through processor status

Hunter fragment measurements now reach the processor through the sole
registration-owned management heartbeat sender. The processor replaces one
snapshot per hunter under the existing registration fence, detaches nested
messages, and projects them into status and topology responses. CLI JSON,
remote conversion, Statistics and all Nodes layouts consume the same values.
Native tap exposes the equivalent snapshot through its virtual hunter. This is
operator diagnostics; the counters do not enter raw packet-loss totals or
processor flow-control decisions.

`HunterStats.fragments` is additive field 52. Version 1 identifies the actual
physical capture epoch and mode, separately from the longer-lived collector
counter epoch and connection lifetime. Both families and primary-reason messages
qualify measured zeros. An absent measurement, unknown version/mode, empty epoch
or unrepresentable gauge remains unavailable for interpretation. Public status
clones preserve unknown data. Older processors ignore the new field; older
hunters produce unavailable data. Stats-bearing reports replace or clear the
fragment snapshot, while reports without stats preserve the previous values.
Registration replacement resets the owner, and late streams cannot overwrite it.

Live measurements are collected after activation, periodically and after readers
join, independently of kernel statistics availability. A dedicated fragment-only
observer leaves full telemetry callback timing and kernel readings unchanged.
It reads existing owner values without advancing clocks or expiry. The final
live snapshot precedes owner retirement and remains last-sampled state, not a
freshness or readiness guarantee. Offline summaries remain unavailable until the
actual scan completes, then publish cumulative pass outcomes with retired zero
gauges, including empty or zero-product passes. Reconstruction attempts remain
distinct from raw fragmented packets forwarded without reconstruction.

The live tap batch identity retains its existing empty legacy epoch. Fragment
telemetry observes the physical scope already stamped on source packets; it does
not relabel packets, renew authorization or change retained-data interpretation.
Capture replacement changes the fragment epoch without resetting source-lifetime
counters. Polling, heartbeat responses, topology copies and families are never
summed into another fragment measurement. Rejection lower-bound markers qualify
only rejection totals/reasons; other legacy counters and exact gauges retain
their existing meanings.

Packet-batch statistics are not a second fragment reporting path. The current
processor batch path updates received packet counts without consuming subsystem
snapshots; historical/replayed batches also lack ordering semantics for replacing
current capture status. Management heartbeats report even when no packets are
forwarded and use the established acknowledged finite-source final report.
Broader batch/counter telemetry remains open.

Implementation: [wire schema](../../api/proto/management.proto),
[qualification/encoding](../../internal/pkg/fragmenttelemetry),
[fragment-only sampling](../../internal/pkg/capture/telemetry.go),
[hunter capture generations](../../internal/pkg/hunter/capture/manager.go),
[collector projection](../../internal/pkg/hunter/stats/collector.go),
[tap source](../../internal/pkg/processor/source/fragment_telemetry.go),
[receiver ownership](../../internal/pkg/processor/hunter/manager.go),
[status/topology](../../internal/pkg/processor/processor_grpc_handlers.go),
[CLI JSON](../../internal/pkg/statusclient/json.go),
[remote conversion](../../internal/pkg/remotecapture/client_conversion.go), and
[remote rendering](../../internal/pkg/tui/components/nodesview/fragments.go).

Regressions cover [wire qualification](../../internal/pkg/fragmenttelemetry/fragmenttelemetry_test.go),
[read-only observer behavior](../../internal/pkg/capture/fragment_observer_test.go),
[actual live hunter capture](../../internal/pkg/hunter/capture/fragment_telemetry_test.go),
[empty offline heartbeat](../../internal/pkg/hunter/connection/fragment_telemetry_test.go),
[actual live/offline tap source](../../internal/pkg/processor/source/fragment_telemetry_test.go),
[actual authenticated RPC/status/JSON and virtual tap](../../internal/pkg/processor/fragment_telemetry_rpc_test.go),
[remote conversion](../../internal/pkg/remotecapture/fragment_telemetry_test.go),
[remote Statistics](../../internal/pkg/tui/components/statistics_fragments_test.go), and
[Nodes layouts](../../internal/pkg/tui/components/nodesview/fragments_test.go).
The existing narrow-terminal regression caught the new footer overflow; wrapping
at the supplied width fixes it while preserving mapped rows and click positions.

Analysis revision remains `network-observations-v13`. No packet/event payload,
retained storage, signature, source custody, configured limit, authorization,
expiry, dependency or performance acceptance gate changes. Management code is
regenerated with the established project tooling; unrelated event API drafts are
preserved through committed overlays during qualification.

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

<a id="hc-22-network-receipt-ownership"></a>

## Network receipt ownership and delayed processing

Packet processing no longer updates a hunter by its claimed capture-source ID.
Direct ingress records validated packet products and receiver contact under the
exact packet-stream registration before processing. Both cancellation and current
registration identity are checked under the manager lock. Re-registration resets
these receiver-owned values; an already admitted stream invalidated by
replacement cannot add traffic to its successor.
Source-reported snapshots and readiness remain independent.

Reliable ingress records newly committed, nonduplicate packet products after
custody acceptance, before local consumption. Accepted duplicates, empty batches
and loss-only controls prove current network contact with zero new products;
refused custody contributes none. Durable acceptance still records duplicate
observations and wakes its consumer before a later receipt-publication rejection.
A registration change after commit therefore cannot strand retained work or
redirect its contact to a replacement. The existing receipt signing, identity,
retirement, authorization and output contracts remain authoritative. A durably
sealed retirement request proves contact before waiting for local consumer
settlement; completing that wait never refreshes contact again.

Authenticated relays refresh only their exact immediate downstream registration,
including its packet generation when a record is reused. Token admission precedes
the negotiated-contract snapshot, and validation after that snapshot prevents
pairing an old negotiated contract with a new receipt owner. Preserved capture
origin IDs remain provenance, not local hunter contact. Central proxies add zero
local products and record validated downstream contact before waiting for the
upstream; that contact observation grants no central acceptance or durable
acknowledgment authority. A pure shape check reuses the existing payload identity,
loss-range and canonical-retirement predicates before proxy contact. Empty, mixed
operation, mismatched identity/sequence and malformed loss messages cannot refresh
contact; dynamic custody history and configured storage limits stay upstream.

Local custody recovery, delayed batches and source adapters have no network
receipt owner. They continue to account processor processing products and retain
original source/session/epoch metadata, without refreshing current hunter
liveness or receipt counts. No sender capture timestamp determines freshness.
Existing monotonic receiver-clock stale intervals, source health, raw-loss units
and flow-control inputs remain unchanged.

Implementation: [direct ingress](../../internal/pkg/processor/processor_grpc_handlers.go),
[reliable ingress and proxy](../../internal/pkg/processor/reliable_packets.go),
[pure reliable-envelope validation](../../internal/pkg/packetreceipt/ingress_validation.go),
[relay ingress](../../internal/pkg/processor/relay_ingress.go),
[hunter receipt ownership](../../internal/pkg/processor/hunter/manager.go),
[relay receipt ownership](../../internal/pkg/processor/downstream/packet_receipts.go),
and [processing boundary](../../internal/pkg/processor/processor_packet_pipeline.go).

Deterministic pre-fix retained-work regression execution reproduced
mutation of current contact time and packet counts in all three cases: historical
replay, restored work and an old queued batch after registration replacement.
Regressions cover [retained work and delayed direct processing](../../internal/pkg/processor/packet_receipt_ownership_integration_test.go),
[actual reliable mTLS custody before consumer startup](../../internal/pkg/processor/packet_receipt_ownership_test.go),
[actual delegated relay with a same-ID/replaced origin](../../internal/pkg/processor/relay_packet_receipts_test.go),
[receiver-clock and cancellation ownership](../../internal/pkg/processor/hunter/packet_receipts_test.go),
[relay generation reuse](../../internal/pkg/processor/downstream/packet_receipts_test.go),
[in-process source adapters](../../internal/pkg/processor/source/grpc_receipt_ownership_test.go),
and [non-mutating envelope checks](../../internal/pkg/packetreceipt/ingress_validation_test.go).

Actual local and three-node proxy retirement fixtures hold settlement while
asserting that ingress contact is already recorded; joined signed retirement and
EOF then preserve the exact contact snapshot. Actual reliable relay fixtures
exercise accepted and duplicate ingress before and after same-ID origin
replacement, preserving exact retained products with the custody consumer stopped.

This closes the scoped receipt-ownership task. BatchStats consumption and ordered
publication of historical versus current source metrics remain open. Analysis
revision stays `network-observations-v13`; no schema, retained storage, signature,
dependency or performance acceptance gate changes.

Independent review found and closed accepted-custody wake ordering, relay
contract/token sampling and local/upstream settlement timing gaps. Final proxy
validation refuses malformed shapes before contact without acquiring central
custody or ACK authority. The migrated per-hunter count test exercises actual
network ingress, then proves that local reprocessing adds global work only.

Final focused envelope and ingress races pass three times in ordinary and LI
builds (processor 2.922s/3.197s; packetreceipt 1.075s/1.066s). Actual reliable
relay acceptance/duplicate/replacement races also pass three times in each
build (1.120s/1.115s). Full final LI races pass processor (160.396s),
packetreceipt (1.699s) and all affected processor subpackages. Supported non-CUDA
build partitions, vet and LI exclusion pass. Manual checks and all English,
German and Catalan editions pass with all 6,646 current messages translated;
the existing gettext/mdBook version warning remains nonfatal. Production and
test source is unchanged during final qualification.

Final serialized `make test` passes all-tag package tests, integration (122.492s)
and dedicated LI suites. The scoped receipt-ownership task is checked: 308 plan
items are checked and 97 remain open. BatchStats consumption and broader source,
custody and telemetry requirements remain open. Production and test source is
unchanged during final qualification.

<a id="hc-22-received-batch-reports"></a>

## Receiver-owned packet-batch reports

Version-1 `packet_batch_reports` is published by receiving processors in status
and each topology node, CLI JSON and remote Nodes/Statistics. It is separate
from current hunter heartbeats. An absent set is unsupported/unavailable; a
qualified empty set has no current reports. Latest batches without source stats
retain metadata and show source statistics unavailable.

Report cells belong to exact direct registrations, configured delegated
relay/origin pairs under current relay registrations, or one actual native
capture activation. Source session IDs and epochs are metadata, not unbounded
history keys. Replacement retires prior cells and changes a nonsecret local
owner epoch. Report publication cannot change source counters, heartbeat
statistics availability, contact time, health, raw loss, flow control or custody.

Stored headers retain immediate peer and original source/session/capture identity,
route-local sequence, sender creation time and actual arrival at network receipt
or native handoff. Private monotonic arrival ordering rejects an older validation
result after a newer received report, independent of sender clocks and sequence
resets. Replay is unknown for best effort, historical or sender-declared current
for reliable ingress, and historical for native offline handoff. Only terminal
local reliable acceptance knows whether a batch is duplicate; proxies do not.
Proxies record valid downstream input before upstream waits. Loss/retirement
controls and locally restored custody processing do not publish packet reports.

Known BatchStats scalars are copied without opaque unknown fields, packets or
policy proofs. Optional counts, source counter epoch and saturation remain
independent of ingress ownership. Fields 20/21 separately qualify queue gauges
and buffer usage: missing is legacy unknown, false unavailable, true measured.
Measured zero capacity is preserved, while percentage availability requires a
consistent positive-capacity sample. Producer owner/gauge sampling is coherent;
checked arithmetic computes native tap usage instead of silently reporting zero.
Counters remain cumulative snapshots with their existing distinct units and
legacy subset relationships. Neither reports nor repeated polls are increments,
unique loss totals, derived rates or readiness evidence.

All consumer boundaries detach nested snapshots. Nodes shows the selected
receiver in its existing scrollable viewport; Statistics shows each receiver
without adding reports to fleet totals, including when local packet and hunter
counts are zero. Qualified empty report sets remain visible. Rendering sanitizes text, preserves
absolute UTC arrival zero, handles small terminal dimensions and rejects an
out-of-range reported percentage for display while preserving the JSON claim.
Unknown report versions stay unqualified rather than guessed.

The additive availability fields need no new delivery negotiation. A dynamic
legacy protobuf descriptor removes fields 20/21 and tests all nine absent/false/
true combinations. Deterministic bytes, batch digest, retained optional counters,
canonical bounds and actual signed receipt verification remain identical through
unknown-field decoding. No retained payload is rewritten and no new storage or
signature version is introduced.

Implementation: [wire contract](../../api/proto/management.proto),
[source availability](../../api/proto/data.proto),
[known-field projection](../../internal/pkg/batchreport/snapshot.go),
[producer queue sampling](../../internal/pkg/hunter/forwarding/manager.go),
[checked usage](../../internal/pkg/pipeline/queue_usage.go),
[native counters](../../internal/pkg/processor/source/local_counters.go),
[direct owner cells](../../internal/pkg/processor/hunter/packet_batch_reports.go),
[relay owner cells](../../internal/pkg/processor/downstream/packet_batch_reports.go),
[native handoff and publication](../../internal/pkg/processor/packet_batch_reports.go),
[remote callback](../../internal/pkg/remotecapture/packet_batch_reports.go),
[CLI JSON](../../internal/pkg/statusclient/json.go), and
[shared remote rendering](../../internal/pkg/tui/components/packet_batch_reports.go).

Regressions cover [payload exclusion and optional projection](../../internal/pkg/batchreport/snapshot_test.go),
[legacy signed compatibility](../../internal/pkg/packetreceipt/batch_stats_compatibility_test.go),
[producer sampled owners](../../internal/pkg/hunter/forwarding/queue_availability_test.go),
[native sampled usage](../../internal/pkg/processor/source/queue_availability_test.go),
[direct ownership/order](../../internal/pkg/processor/hunter/packet_batch_reports_test.go),
[bounded relay cells](../../internal/pkg/processor/downstream/packet_batch_reports_test.go),
[actual mTLS and native integrations](../../internal/pkg/processor/packet_batch_reports_integration_test.go),
[JSON availability](../../internal/pkg/statusclient/packet_batch_reports_test.go),
[remote callback](../../internal/pkg/remotecapture/packet_batch_reports_test.go),
[TUI projection](../../internal/pkg/tui/packet_batch_reports_test.go), and
[receiver rendering and dimensions](../../internal/pkg/tui/components/packet_batch_reports_test.go).

Analysis revision remains `network-observations-v13`. No selection, authorization,
expiry, resource bound, dependency or performance acceptance gate changes. Broader
stage-loss, unique owned-byte, shutdown and general telemetry tasks remain open.

Focused producer, receiver, compatibility and presentation regressions pass three
times under the race detector in ordinary and LI builds. Actual mTLS ingress
tests carry direct, relayed and reliable reports through status, topology and
JSON, while native handoff and restored custody tests establish their different
publication behavior. Review found a zero-local-packet Statistics empty-state
guard; actual `PreparePresentation`/`View` regressions now cover both populated
and qualified empty receiver sets without changing packet or hunter totals.

Full affected LI races pass processor (175.023s), hunter forwarding (7.900s),
source (3.518s), remote capture (2.973s), status client (1.264s), TUI (143.980s),
components (106.035s), and all affected batch-report, receipt, pipeline,
hunter/processor/TUI subpackages. After the Statistics visibility fix, the final
full TUI LI race run passes TUI (85.004s), components (64.118s) and all TUI
subpackages. Supported non-CUDA build
partitions, vet and LI implementation exclusion pass. Generated data and
management Go reproduce exactly with the established protobuf toolchain.

Manual checks and all English, German and Catalan editions pass with all 6,649
current messages translated. The existing gettext/mdBook version warning remains
nonfatal. The additive BatchStats fields preserve legacy signed bytes, optional
presence and retained custody without negotiation or migration.

Final serialized `make test` passes all-tag packages, integration (128.981s) and
dedicated LI suites. The scoped received-batch report row is checked: 309 plan
items are checked and 97 remain open. Production and test source stayed unchanged
during final qualification. Broader source-stage, unique owned-byte, shutdown and
telemetry requirements remain open.

<a id="hc-22-selection-revalidation"></a>

## Qualified queued selection-revalidation refusals

Hunter and native tap distinguish qualified terminal revalidation refusals of
already-queued selected packet products from the legacy mixed post-capture drop
aggregate. Optional `selection_revalidation_rejected_packet_products` is field
53 on `HunterStats` and field 22 on `BatchStats`. The unit is a packet-product
envelope, cumulative within the source counter epoch. This is a nonadditive
classified subset of existing drops, not all policy rejection or globally unique
final packet loss. Broader stage/reason reconciliation remains open.

The qualified stage covers schema-valid ordinary captured selection callbacks
and supported typed ordinary predicate checks with no surviving original
selection. Continuing local association checks can participate. Initial
selection misses, malformed evidence, missing or unsupported typed validators,
signed/learned proof errors, opaque remote/RADIUS alternatives, resource/queue
refusal, encoding/send failure and shutdown/retirement do not enter this stage.
Partial selection with a surviving original predicate remains admitted.

Review traced actual remote-signalling and empty-proof remote-media paths.
Absent serialized proof is insufficient to classify their callbacks. Native
policy publication explicitly marks opaque checks through its existing enqueue
gateways. The hunter's remote RTP source carries a local diagnostic exclusion
through capture-to-envelope conversion, without changing interface signatures,
selection proof, packet admission or authorization. That exclusion never grants
selection and is not transported as authority or report payload.

Owners record the new subset and legacy aggregate within one snapshot barrier;
saturation is sticky in their existing source epoch. Rejected products are
removed before later seal/send/consumer checks, so repeated flushes or consumer
callbacks cannot count them again. Release/completion ownership is unchanged.
Native batches retain the snapshot taken during publication: subsequent sealing
or consumer refusal updates future source observations and does not rewrite a
previous batch or receiver-owned report.

Heartbeat and native virtual-hunter status, packet-batch adapters, receiver
reports, CLI JSON and every remote topology/status projection preserve detached
optional absence, measured zero and value. Replacing a source with an older peer
clears availability. Nodes and Statistics label the per-source classified subset
without adding it to fleet drops, ratios, health or flow-control decisions.
Actual remote Statistics can show distributed source diagnostics with no local
packets; receiver-only zero-local views remain supported.

Legacy signed-custody tests remove field 22 from a dynamic protobuf descriptor
and exercise absent, measured zero and saturated values through actual signed
receipt verification, canonical bounds, protected-wire validation and concrete
unknown-field replay. Exact deterministic bytes remain unchanged. No signature,
storage, negotiated profile, dependency or configured resource bound changes.
Analysis revision remains `network-observations-v13`.

Implementation: [hunter collector](../../internal/pkg/hunter/stats/collector.go),
[hunter decisions and publication](../../internal/pkg/hunter/forwarding/manager.go),
[native queued checks](../../internal/pkg/processor/source/batching.go),
[native publication](../../internal/pkg/processor/source/local.go),
[native ordinary gateway](../../internal/pkg/processor/source/native_processor.go),
[opaque native policy gateway](../../internal/pkg/processor/source/voip_policy.go),
[optional batch adapters](../../internal/pkg/pipeline/grpcadapter/adapter.go),
[known-field reports](../../internal/pkg/batchreport/snapshot.go),
[CLI JSON](../../internal/pkg/statusclient/json.go), and
[source rendering](../../internal/pkg/tui/components/statistics_losses.go).

Regressions: [collector barriers and saturation](../../internal/pkg/hunter/stats/selection_revalidation_test.go),
[queued sealing and sending](../../internal/pkg/hunter/forwarding/selection_revalidation_test.go),
[native selection and opaque controls](../../internal/pkg/processor/source/selection_revalidation_test.go),
[actual native virtual status](../../internal/pkg/processor/local_selection_revalidation_test.go),
[wire presence](../../internal/pkg/pipeline/grpcadapter/selection_revalidation_test.go),
[legacy signed custody](../../internal/pkg/packetreceipt/selection_revalidation_compatibility_test.go),
[actual mTLS received reports](../../internal/pkg/processor/packet_batch_reports_integration_test.go),
[actual empty-proof remote RTP and local-only diagnostics](../../internal/pkg/hunter/remote_selection_diagnostics_test.go),
[remote conversion](../../internal/pkg/remotecapture/selection_revalidation_test.go),
[CLI JSON availability](../../internal/pkg/statusclient/selection_revalidation_test.go),
[all remote topology paths](../../internal/pkg/tui/selection_revalidation_test.go), and
[actual views and nonadditive ratios](../../internal/pkg/tui/components/selection_revalidation_test.go).

Final-source full LI races pass capture (30.298s), VoIP (18.697s), hunter
(41.966s), forwarding (7.885s), stats (2.129s), processor (156.486s), source
(3.239s), and affected capture/VoIP/hunter/pipeline subpackages. Full consumer LI
races pass remote capture (3.012s), status client (1.303s), TUI (162.579s),
components (122.753s) and affected TUI subpackages. Focused hunter carrier
races pass three ordinary and LI repetitions, including actual empty-proof
remote RTP rule withdrawal, partial survivors and once-only release. Native
refusal regressions pass three LI repetitions, followed by full source
qualification after the shared carrier guard. Legacy signed compatibility and
optional batch adapters pass three ordinary and LI race repetitions; known-field
report projection passes three LI repetitions.

Supported non-CUDA build partitions, vet and LI implementation exclusion pass
again after the carrier addition. Exact generated data and management Go match
the established toolchain. Manual checks and all English, German and Catalan
editions pass with all 6,650 current messages translated. The existing
gettext/mdBook version warning remains nonfatal. No production or test source
changes follow final qualification.

Final serialized `make test` passes all-tag packages, integration (118.897s) and
dedicated LI suites. The scoped queued selection-revalidation row is checked:
310 plan items are checked and 97 remain open. Production and test source stayed
unchanged during final qualification. A read-only audit keeps the broader
cumulative-counter row open: actual processor processing, upstream handoff and
registration-owned receipt counters still use wrapping increments. Their units
need independent lifetime/overflow metadata; source saturation must not be reused
for them. No additional tests or implementation are claimed by that audit.

<a id="hc-22-processor-packet-counts"></a>

## Processor-owned packet work and accepted ingress counts

Three processor-owned packet-product counters now saturate instead of wrapping:
actual processing observations, successful whole-message upstream handoffs and
accepted products for each exact current direct packet registration. They retain
their different existing meanings. Processing includes native tap and local
retained replay; successful Send is not unique delivery or custody acceptance.
A reliable duplicate/loss control contributes zero accepted products while still
proving contact. Refused/stale/canceled ingress and local replay cannot update a
current registration's count or contact.

`ProcessorStats.packet_work_counters` (29) and
`ProcessorNode.packet_work_counters` (13) expose versioned `PacketWorkCounters`.
One processor-construction epoch survives upstream stream/manager replacement.
Per-counter sticky overflow markers qualify processing and successful handoff
independently. The owner barrier produces one detached observation of counts and
markers; legacy totals mirror those exact values. Compatibility-only minimal
owners still saturate without inventing qualified metadata.

`ConnectedHunter.packet_receipt_counters` (12) exposes versioned
`PacketReceiptCounters`. The existing registration lock protects accepted count,
sticky overflow marker and an independent nonsecret lifetime epoch. Replacement
creates a new epoch/count; source heartbeats cannot replace this metadata.
Detached reads create no epoch or count. Event-mode registrations and native
virtual hunters have no network receipt owner. Source statistics availability,
epochs and saturation remain independent.

Version 1 and a nonempty epoch qualify measured zero and false. Missing, empty
or future-version metadata remains unavailable for interpretation. Exact
`MaxUint64` is exact until positive overflow, after which saturation is sticky,
including zero-product contact. Status/topology, child-connected events, CLI
JSON, optional remote status callbacks, connection storage and all TUI topology
projections preserve detached snapshots. Nodes and Statistics show receiver work
and per-source registration receipts without adding them to source/fleet totals,
loss ratios, health or flow control. Actual zero-local work-only and receipt-only
views and narrow scrollable Nodes panes are covered.

A dynamic management descriptor omitting the three additive fields represents
older status/topology readers. Absent, zero, exact maximum, overflow, unknown
version and empty-epoch observations preserve exact deterministic bytes through
old-reader forwarding, including nested child topology and independent source
statistics. No data payload, retained storage, signature, authorization, expiry,
configured resource limit, dependency or performance gate changes. Analysis
revision remains `network-observations-v13`.

Implementation: [work owner/barrier](../../internal/pkg/processor/packet_work_counters.go),
[actual processing](../../internal/pkg/processor/processor_packet_pipeline.go),
[successful upstream sends](../../internal/pkg/processor/upstream/manager.go),
[coherent legacy mirrors](../../internal/pkg/processor/stats/collector.go),
[registration owner](../../internal/pkg/processor/hunter/manager.go),
[server projections](../../internal/pkg/processor/processor_grpc_handlers.go),
[shared qualification](../../internal/pkg/processorcount/snapshot.go),
[remote callback](../../internal/pkg/remotecapture/processor_counters.go), and
[shared rendering](../../internal/pkg/tui/components/processor_counters.go).

Regressions: [work lifetime, actual processing/native tap and barriers](../../internal/pkg/processor/packet_work_counters_test.go),
[whole-message Send and replacement](../../internal/pkg/processor/upstream/packet_work_test.go),
[receipt ownership and saturation](../../internal/pkg/processor/hunter/receipt_counter_saturation_test.go),
[actual mTLS ingress, duplicate/loss controls and custody replay](../../internal/pkg/processor/packet_receipt_counters_integration_test.go),
[legacy management compatibility](../../internal/pkg/processorcount/compatibility_test.go),
[remote conversion](../../internal/pkg/remotecapture/processor_counters_test.go),
[JSON](../../internal/pkg/statusclient/processor_counters_test.go),
[TUI status/topology ownership](../../internal/pkg/tui/processor_counters_test.go), and
[actual views, availability and nonadditive ratios](../../internal/pkg/tui/components/processor_counters_test.go).

The broad cumulative-counter row remains open. Read-only follow-up identified
wrapping upstream route-drop counts, event-router loss observations and private
virtual-interface injection errors. Their own units/lifetimes require separate
qualification; the new work/receipt markers do not cover them. This audit adds no
claim of newly executed tests or completion of those counter families.

Focused work/receipt and consumer regressions pass three LI race repetitions,
with receipt/consumer and old-reader compatibility tests also passing three
ordinary race repetitions. Real mTLS ingress covers direct acceptance, reliable
duplicates and loss controls, exact maximum/overflow, replacement and actual
custody replay without successor receipt mutation. Native finite capture and
actual upstream Send boundaries preserve distinct processing/handoff meaning.

Full affected LI races pass processor (167.711s), processor counter compatibility
(1.040s), remote capture (2.930s), status client (1.248s), TUI (137.977s),
components (102.370s), and all affected processor/TUI subpackages. Supported
non-CUDA build partitions, vet and LI implementation exclusion pass. Management
Go generation reproduces exactly with the established toolchain. Manual checks
and all English, German and Catalan editions pass with all 6,653 current messages
translated; the existing gettext/mdBook version warning remains nonfatal.
Production and test source is unchanged during final qualification.

The final serialized `make test` passes all-tag unit and integration tests
(integration 127.215s) and every dedicated LI package. This scoped item is
complete: the plan now contains 311 checked and 97 unchecked items. The broader
cumulative-counter item remains open.

<a id="hc-22-forwarding-counts"></a>

## Forwarding diagnostic lifetimes and saturation

Processor-owned forwarding diagnostics now cover two packet-route drop
observations and five upstream event-loss boundary observations. The independent
owner is allocated at processor construction and injected into upstream managers;
event routers inherit that same owner. It survives stream, manager, router and
child-route replacement. Standalone managers allocate their own owner. Legacy
literal fixtures have a safe zero-value fallback with an empty, unqualified
epoch; reads never construct authority or a diagnostic lifetime.

`RouteStatus.forwarding_counters` (field 9) and
`ProcessorNode.forwarding_counters` (field 14) carry version 1 metadata. Nonempty
epochs qualify all zero/false scalars. Missing, empty-epoch and future-version
messages remain unavailable for interpretation, while clones/forwarding preserve
unknown fields. Counts and independent sticky overflow markers share a snapshot
barrier. Exact maximum remains exact; only positive overflow becomes a lower
bound, which later zero observations cannot clear.

`dropped_batch_attempts` and `dropped_packet_products` observe existing rejected
or discarded packet batch attempts and their products. Empty batches can add one
attempt and zero products; repeated attempts can repeat observations. The legacy
route fields mirror one snapshot rather than independently sampled counters.
Event observations preserve capture, analysis, queue (dispatch/buffer),
unsupported-kind and transport boundaries. They may include relayed reports and
are not unique final losses. Diagnostic saturation never changes exact pending
loss `Count`/ranges, identity deduplication, custody, durable recovery, admission,
authorization, expiry, configured limits, queue pressure, health or flow control.

Native tap's existing event-loss projections source counts and event overflow
from the processor owner, including intervals without an active event router.
Only event markers can qualify that existing parent overflow. Packet-drop
markers cannot mark capture overflow. Source epochs, work counters and
registration receipts remain separate. Private virtual-interface errors now
saturate with a sticky marker within their existing processor lifetime. Their
mixed per-product/per-batch observation units stay private and are not recast as
packet losses.

Status and hierarchical topology retain detached snapshots, including initial
child-connected events. JSON preserves nested route metadata and separate
receiver forwarding observations. Optional status callbacks and remote
Nodes/Statistics preserve nil clearing for older peers, zero versus unavailable,
future messages, per-counter lower bounds and receiver scope. Forwarding-only
receivers with no hunters remain visible. No new fleet sums, source loss ratios,
rates or policy decisions are inferred.

Implementation and regression evidence:

- [x] [Shared owner, checked additions and detached snapshot barrier](../../internal/pkg/processorcount/forwarding.go) and [all counter/marker, concurrency and restart controls](../../internal/pkg/processorcount/forwarding_test.go).
- [x] [Actual upstream queue/send/shutdown, dispatcher drop, exact loss-range and shared-owner recovery controls](../../internal/pkg/processor/upstream/forwarding_counters_test.go).
- [x] [Processor status/topology/JSON mirrors, native event overflow, absent route, private VIF rejection and alternate acceptance](../../internal/pkg/processor/forwarding_counters_test.go).
- [x] [Legacy descriptor status/root/child roundtrips and unknown-field retention](../../internal/pkg/processorcount/forwarding_compatibility_test.go).
- [x] [Remote status callback and clones](../../internal/pkg/remotecapture/forwarding_counters_test.go), [JSON](../../internal/pkg/statusclient/forwarding_counters_test.go), [TUI status/topology ownership](../../internal/pkg/tui/forwarding_counters_test.go) and [actual views, availability, viewport and nonadditive source ratios](../../internal/pkg/tui/components/forwarding_counters_test.go).

The broader stage-accounting and cumulative-counter items remain open. These
forwarding observations do not resolve other counters' units, durability or
product-stage classification. Analysis revision stays `network-observations-v13`.

Focused owner/upstream and consumer regressions pass three LI race repetitions;
processor projection/VIF and compatibility regressions pass three ordinary race
repetitions. Independent read-only upstream/projection and consumer reviews
report no material findings. Full affected LI race tests pass processor
(171.471s), upstream (19.051s), processor counter compatibility (1.088s), remote
capture (2.992s), TUI (101.331s), components (79.079s) and every affected
processor/TUI subpackage. Supported non-CUDA build partitions, vet and LI
implementation exclusion pass. Management Go generation reproduces exactly.
Manual checks and all English, German and Catalan editions pass, with all 6,655
current messages translated; the existing gettext/mdBook version warning remains
nonfatal. Production and test source stays unchanged during final qualification.

Read-only follow-up identifies a separate RTP-attribution gap: hunter handler
counts and scoped-domain aggregation still use wrapping additions, while
end-of-pass polling can replace run-owned totals with a newly constructed
handler's zero snapshot. Native source attribution increments also bypass its
checked counter helper. An additive source/run-owned recorder with checked
fallback snapshots is the next scoped correction; no implementation or new
verification of that family is claimed here.

The final serialized `make test` passes all-tag packages, integration (122.630s)
and every dedicated LI package. The scoped forwarding item is complete: the
plan now contains 312 checked and 97 unchecked items. The broader cumulative
counter and stage-accounting rows remain open. Source remained frozen through
final validation.

<a id="hc-22-rtp-attribution-counts"></a>

## Source-owned RTP attribution outcomes

The three existing RTP attribution fields retain their source-owned counter epoch
and sticky source overflow observation. Hunter VoIP handlers now record each
nonresolved outcome directly into the run collector at the original attribution
boundary. The tuple preserves unresolved/ambiguous classification and inheritance
suppression without altering direct selection, call ownership, inherited
provenance or forwarding decisions. Resolved outcomes add no exceptional count;
unknown nonresolved leaf outcomes retain the existing suppressed-only behavior.

Both `Hunter.SetPacketProcessor` and forwarding-manager setup bind an optional
recorder before processing. This includes the direct event-analysis path, which
can bypass packet forwarding managers. Fixed scoped-domain routers delegate the
same recorder into every child. Binding never replays prior local history;
forwarding managers skip legacy snapshot polling for bound implementations. Old
callbacks retain their source collector for joined completion, and finite-pass
rebuilds or manager replacement cannot replace production cumulative totals with
zero from a fresh handler. Legacy custom providers/sinks retain the existing
snapshot compatibility path; no stronger lifetime is claimed for those adapters.

The collector adds all three deltas under its existing source counter barrier;
`CounterSnapshot` and heartbeat `ToProto` publish the same counts and marker.
Standalone handler snapshots have a local barrier and sticky overflow observation.
Scoped legacy aggregation uses checked sums and retains child overflow. Exact
`MaxUint64` is exact; positive overflow clamps and sticks. Recorder callbacks run
after releasing the leaf lock, including reentrant snapshot or binding calls.

Native tap uses the existing checked source helper for all three increments.
Its actual unresolved/ambiguous RTP path saturates without wrapping, while
resolved media and direct packet selection remain unchanged. Source status and
batch marker retain their existing lifetime and format. These observations are
not original captures or additional packet loss, and do not change custody,
authorization, expiry, queues, configured limits, rates, health or flow control.
No wire, signature, storage, dependency or performance gate changes are needed.

Implementation and regression evidence:

- [x] [Leaf outcome recording, passive snapshots and callback delegation](../../internal/pkg/voip/udp_handler_hunter.go), with [actual ownership outcomes, binding, overflow and concurrency controls](../../internal/pkg/voip/rtp_attribution_recorder_test.go).
- [x] [Collector source lifetime and coherent publication](../../internal/pkg/hunter/stats/rtp_attribution_test.go), [actual forwarding processing, no polling/recount, delayed tail and legacy compatibility](../../internal/pkg/hunter/forwarding/rtp_attribution_test.go), and [direct hunter binding/replacement](../../internal/pkg/hunter/rtp_attribution_binding_test.go).
- [x] [Actual single/scoped finite factory generations and checked aggregation](../../cmd/hunt/voip_attribution_test.go).
- [x] [Native checked source outcomes, concurrent snapshots and actual unresolved/ambiguous/resolved packet processing](../../internal/pkg/processor/source/rtp_attribution_counters_test.go).

The broader cumulative-counter and stage-accounting items remain open pending
separately scoped evidence. Analysis revision stays `network-observations-v13`.

Focused leaf and actual finite-factory regressions pass three ordinary and LI
race repetitions. Collector, forwarding/direct-hunter binding and native-source
regressions pass three LI race repetitions; native tests include actual
unresolved, ambiguous and resolved packet processing. Independent read-only
reviews of source binding and leaf/router/native arithmetic report no material
findings. Full affected LI race tests pass hunter (39.341s), forwarding
(7.893s), hunter stats (2.161s), VoIP (18.454s), native source (3.611s),
processor (176.988s), hunt command (6.165s), counter utilities (1.012s) and every
affected hunter/VoIP subpackage. Supported non-CUDA build partitions, vet and LI
implementation exclusion pass. Manual checks and all English, German and Catalan
editions pass with all 6,656 current messages translated; the existing
gettext/mdBook version warning remains nonfatal. Production/test source remains
unchanged during final qualification.

Read-only follow-up keeps the broad cumulative-counter item open. Published
TCP stream diagnostics still use wrapping process-global signed counters and can
be reset by TUI capture lifecycle under an unchanged native source epoch
(`internal/pkg/voip/tcp_metrics.go`, `cmd/tap/tap_voip.go`, `internal/pkg/tui/capture_lifecycle.go`). Other
separately scoped publication gaps remain in PCAP lifecycle counters, SIP retry
diagnostics, notice-command/logstream outcomes, DNS notice metadata propagation,
media-admission diagnostics and LI encoding observations. Their exact gauges,
authority generations, completion bookkeeping and source attribution must remain
independent from diagnostic saturation. No new implementation or tests for these
families are claimed here. Legacy RTP custom adapters retain snapshot behavior;
all current production providers use the new additive binding.

The final serialized `make test` passes every all-tag package, integration
(128.229s) and every dedicated LI package. This scoped RTP attribution item is
complete: the plan now has 313 checked and 97 unchecked items. Broader cumulative
counter and stage-accounting work remains open. Production/test source stayed
frozen through final validation.

<a id="hc-22-call-diagnostics"></a>

## SIP retry and PCAP owner diagnostics

Three independent diagnostic owners now retain their existing cumulative
observation units with checked additions and sticky overflow markers. Their
constructor-only epochs never authorize capture, retries, call admission or
output. Status reads create detached observations without allocating lifetimes.
Nil/literal owners have unavailable metadata rather than fabricated measured
zero. Exact `MaxUint64` remains exact; positive overflow clamps and sticks.

The SIP retry aggregator owns retries seen, recovered calls, retry-window
expiries, rejected attempts and rejected media. Its diagnostic barrier is
separate from call-state locking, preserving call removal/reset, attempt version,
retry deadlines, selection and recovery behavior. New aggregators start new
epochs; ordinary retry/call transitions keep the existing one.

The PCAP writer manager independently owns four finalization-reason counts,
suppressed late packet products, filename collisions and callback failures. The
shared call-lifecycle registry owns tombstone capacity evictions under its own
lock/epoch. Writer replacement sharing a registry replaces only writer metadata.
Active writers, active calls and tombstones remain exact gauges. Identity
generations/incarnations, in-flight accounting, callback completion, admission,
tombstone expiry and shutdown authority remain unchanged. Callbacks do not run
under the diagnostic lock; reentry preserves existing completion semantics.

`DiagnosticCounterMetadata` version 1 plus nonempty epoch qualifies cumulative
counts and a false marker, including measured zero. Absent, empty-epoch and
future metadata remain unavailable for interpretation. Additive fields are
`SIPRetryTelemetry.counters` 6, `PcapWriterTelemetry.writer_counters` 11 and
`lifecycle_counters` 12. Processor status publishes PCAP in field 30; topology
adds retry 15 and PCAP 16. Existing heartbeat and native virtual-hunter PCAP
projections carry the same independent owner metadata. No source saturation is
borrowed, and component overflow does not mark capture counters.

Protocol clones and optional remote callbacks retain whole messages and unknown
future protobuf fields, with nil clearing for older peers. CLI JSON retains
known field values and future-version metadata without interpreting it. Root/child topology and initial
child-connected publication preserve owner domains. Nodes and Statistics show
per-receiver diagnostics, including qualified zero-only receivers without
hunters. Native hunter PCAP is retained as an alias, never summed with receiver
observations. No new fleet sums, packet-loss totals, rates, health, custody or
flow-control decisions are derived from these counters.

Implementation and regression evidence:

- [x] [SIP retry owner and coherent counter boundary](../../internal/pkg/voip/call_aggregator.go), with [actual recovery/rejection, exact maximum/overflow, lifetime and concurrency tests](../../internal/pkg/voip/sip_retry_counters_test.go).
- [x] [Writer counter barrier](../../internal/pkg/processor/pcap_writer.go), [independent registry eviction lifetime](../../internal/pkg/processor/call_lifecycle.go) and [actual finalization, callback, collision, suppression, shared replacement and gauge controls](../../internal/pkg/processor/pcap_counter_qualification_test.go).
- [x] [Actual processor status/topology/JSON/native projection](../../internal/pkg/processor/call_diagnostics_test.go) and [old-reader heartbeat/status/root/child compatibility](../../internal/pkg/processorcount/call_diagnostics_compatibility_test.go).
- [x] [Remote callback](../../internal/pkg/remotecapture/protocol_diagnostics_test.go), [JSON](../../internal/pkg/statusclient/protocol_diagnostics_test.go), [TUI ownership](../../internal/pkg/tui/protocol_diagnostics_test.go) and [actual views, availability, viewport and independent source ratios](../../internal/pkg/tui/components/protocol_diagnostics_test.go).

The broad cumulative-counter and stage-accounting rows remain incomplete for
other independently scoped families. Analysis revision remains
`network-observations-v13`; management metadata does not change retained packet
formats, signature domains, authority, expiry or configured resource limits.

Focused writer/registry and consumer regressions pass three ordinary and LI race
repetitions. Retry-owner, projection and old-reader regressions pass three LI
race repetitions; projection checks also retain existing 503 retry/restart PCAP
and LI behavior. Independent owner/projection and consumer reviews report no
material findings. Full affected LI races pass processor (157.839s), VoIP
(20.303s), counter compatibility (1.115s), status client (1.247s), remote capture
(2.942s), TUI (87.990s), components (65.956s), and every affected processor/VoIP/TUI
subpackage. Supported non-CUDA build partitions, vet and LI implementation
exclusion pass. Management generation reproduces exactly. Manual checks and all
English, German and Catalan editions pass with all 6,658 current messages
translated; the existing gettext/mdBook version warning remains nonfatal.
Production/test source is frozen during the final race/project qualification.

Read-only TCP follow-up confirms that a cast-only correction would not repair
ownership: tap reads process-global metrics that TUI can reset. A capture/run
diagnostic owner should be injected through `voip.Config` into factories and
streams above domain/shard/replay-pass creation, retained across joined
replacements, and published with independent metadata. TUI capture reset must
not reset another capture's observations; legacy process-global diagnostics
remain separate. This is proposed next work, with no implementation or tests
claimed in this increment.

The final serialized `make test` passes all-tag packages, integration (128.977s)
and every dedicated LI package. The two scoped retry/PCAP items are complete:
the plan now contains 315 checked and 97 unchecked items. Broader cumulative
counter and stage-accounting work remains open. Production/test source stayed
frozen through final validation.

<a id="hc-22-tcp-diagnostic-ownership"></a>

## Capture-owned TCP SIP diagnostics

The seven published TCP SIP counters now use one explicit capture-run owner,
injected through `voip.Config` before stream factories are created. Checked
`uint64` additions and a coherent snapshot preserve exact maximum separately
from positive overflow, with a sticky owner marker. Snapshot reads do not mint
epochs. Retentions, chunks, controls and replacement bytes keep their existing
observation units and parser/control boundaries.

Hunter collectors and native tap sources retain that owner across domains,
reassembly shards and joined capture-pass replacements. Distinct runtimes have
distinct epochs even when a factory closure is reused. Local TUI reassembly
stages own separate counters; restarting a capture no longer resets process-wide
TCP debug metrics. Retired stages cannot overwrite the current stage snapshot.
Legacy global debug metrics remain a separate aggregate.

`HunterStats.tcp_counters` field 54 qualifies the existing seven scalar fields
30–36 with independent diagnostic metadata. Version 1 and a nonempty epoch
qualify measured zero; absent, empty or future metadata remains unavailable.
The processor retains detached metadata and all seven values from actual hunter
heartbeats through status and topology, including native tap. Health-only
heartbeats retain observations; stats-bearing legacy reports clear availability.
Remote conversion, CLI JSON and per-hunter Nodes/Statistics retain scope without
changing source epochs, overflow, packet counts, rates, health or flow control.
Unknown protobuf fields survive owned clones and older-reader wire round trips.

Implementation and regression evidence:

- [x] [Checked owner and passive coherent snapshots](../../internal/pkg/tcpsipcount/owner.go), with [every counter maximum, overflow, zero and concurrency](../../internal/pkg/tcpsipcount/owner_test.go).
- [x] [Actual stream, pool, orphan/replacement, idle and rearm boundaries plus reset isolation](../../internal/pkg/voip/tcp_diagnostics_owner_test.go).
- [x] [Hunter single/scoped pass replacement](../../cmd/hunt/voip_tcp_diagnostics_test.go), [native domains/shards/policy replacement](../../cmd/tap/voip_tcp_diagnostics_test.go), [collector publication](../../internal/pkg/hunter/stats/tcp_diagnostics_test.go) and [native source metadata isolation](../../internal/pkg/processor/source/tcp_diagnostics_test.go).
- [x] [Detached heartbeat ownership](../../internal/pkg/processor/hunter/tcp_diagnostics_test.go), [actual processor status/topology/native/JSON publication](../../internal/pkg/processor/tcp_diagnostics_test.go) and [older-reader compatibility](../../internal/pkg/processorcount/tcp_diagnostics_compatibility_test.go).
- [x] [Remote conversion](../../internal/pkg/remotecapture/tcp_diagnostics_test.go), [JSON](../../internal/pkg/statusclient/tcp_diagnostics_test.go), [TUI stage ownership, final-publication ordering and topology paths](../../internal/pkg/tui/tcp_diagnostics_test.go), and [actual local/remote views and source-ratio isolation](../../internal/pkg/tui/components/tcp_diagnostics_test.go).

The earlier read-only TCP follow-up described the pre-change gap; this increment
supplies its implementation evidence. Broader cumulative-counter and
stage-accounting rows remain open for independently scoped families, including
notice/logging, media-admission and LI diagnostics. Analysis revision remains
`network-observations-v13`. No packet payload, signature domain, authorization,
expiry, durability, resource limit or performance acceptance gate changes.

Focused owner/leaf regressions pass ordinary tests and three LI race
repetitions. Runtime composition, projection/compatibility and consumer checks
pass three ordinary and LI race repetitions. Independent read-only
reviews report no material findings after correcting same-stage TUI sample
ordering; the deterministic regression joins a parked publication and real
stage close. Full affected LI race suites pass VoIP (18.893s), hunt (6.814s),
tap (15.509s), hunter (39.391s), native source (3.566s), processor (150.615s),
receiver manager (1.070s), counter compatibility (1.141s), remote capture
(2.911s), status client (1.222s), TUI (84.281s), components (63.224s) and every
affected subpackage. Supported non-CUDA build partitions, vet and LI
implementation exclusion pass. Management generation reproduces exactly.
Manual checks and all English, German and Catalan editions pass with all 6,659
current messages translated; the existing gettext/mdBook version warning remains
nonfatal. Production/test source stays frozen through final qualification.

Read-only follow-up identifies a narrower remaining publication gap:
`GetNoticeStats` and `dnsNoticeStatusProto` omit the existing, independently owned
runtime and dispatcher epochs/overflow markers. `DNSNoticeStats` mixes their
counts with notice-command outcomes and shared logstream observations; one
borrowed source epoch cannot qualify the message. Current publication reaches
status JSON, without topology or TUI notice-stat diagnostics. Notice-command
`admitted`/`finished` and deduplication identities are completion/authorization
state; queue depths, capacities and identity counts are gauges. Logstream
flush/stop completion controls are also independent of diagnostic totals. No
implementation or tests for these remaining families are claimed here.

The final serialized `make test` passes every all-tag package, integration
(128.163s) and every dedicated LI package. The scoped TCP diagnostic item is
complete: the plan now contains 316 checked and 97 unchecked items. Broader
cumulative-counter and stage-accounting rows remain open. Production/test
source stayed frozen through final qualification.

<a id="hc-22-notice-log-diagnostics"></a>

## Notice and shared log diagnostic ownership

`DNSNoticeStats` no longer strips runtime and dispatcher diagnostic lifetimes.
Four separate `DiagnosticCounterMetadata` fields qualify existing observations:
`runtime_counters` 16 for emitted/suppressed/dropped/action-dropped findings,
`command_counters` 17 for command outcomes, `log_counters` 18 for shared log
observations and `dispatcher_counters` 19 for shared dispatcher sink observations.
`command_ignored` 20 completes the existing command outcome projection. Earlier
scalar fields retain their units. Version 1 and a nonempty epoch qualify zero
and false; absent, empty-epoch and future metadata remain unavailable.

The runtime marker is its direct owned-counter marker, independent of tracker,
retention and source overflow. Runtime Reset/EOF retain its lifetime. Dispatcher
replacement uses its own new epoch. Command sinks now saturate completed,
failed, dropped, duplicate and ignored outcomes under their existing mutex.
Their constructor-only epoch is independent of detector authority generations.
Admission/finished counts, deduplication identities, queue limits, command
eligibility and invocation, cancellation, Flush and Close keep their existing
control semantics. Queue depth and identity count remain exact gauges.

Shared log sinks now saturate enqueued/written/dropped/error/rotation counts with
one passive snapshot barrier and sticky owner overflow. Exact `MaxUint64` stays
exact; positive overflow clamps and sticks. The barrier does not span builders,
I/O, hooks or logging. Per-stream warning drop counts also clamp rather than
wrap, and surface overflow without inventing a precise delta. Existing returned
Flush/Stop errors and builder refusals retain their original boundaries. Already
admitted asynchronous rotation hooks may record their final error after writer
Close under the same sink lifetime; completion channels and queue gauges remain
independent of telemetry.

Processor status and CLI JSON preserve all four groups and existing counts as
detached observations, including future metadata and nil clearing. Protocol
clones retain unknown protobuf fields. This scoped increment uses the existing
status publication path;
it does not claim topology or TUI notice-stat publication. Shared log counts
cover all registered streams, and dispatcher sink counts all registered sinks.
They are not unique DNS losses, source loss increments, rates, health, custody
or flow-control inputs. Counter epochs do not authorize actions or recovery.

Implementation and regression evidence:

- [x] [Local command owner and checked outcomes](../../internal/pkg/processor/notice_command_sink.go), with [actual success/failure/refusal/duplicate/ignore/cancel/drain and completion authority tests](../../internal/pkg/processor/notice_command_counters_test.go).
- [x] [Shared log sink and warning counts](../../internal/pkg/logstream/sink.go), with [actual output/rotation/error/drop, reentrant callbacks, asynchronous tail and counter/gauge tests](../../internal/pkg/logstream/counter_qualification_test.go).
- [x] [Same-owner runtime projection](../../internal/pkg/processor/protocol_events.go), [four-group status projection](../../internal/pkg/processor/dns_notice_stats.go) and [actual notice emission/suppression, action/output refusal, Reset/EOF, JSON and maximum/availability tests](../../internal/pkg/processor/notice_counter_projection_test.go).
- [x] [Detached JSON and independent groups](../../internal/pkg/statusclient/notice_diagnostics_test.go) and [old-reader status compatibility](../../internal/pkg/processorcount/notice_diagnostics_compatibility_test.go).

The earlier read-only notice/log follow-up described the pre-change gap. The
broader cumulative-counter and stage-accounting items remain open for separately
scoped evidence, including media-admission and LI diagnostics. Analysis revision
remains `network-observations-v13`; no new performance acceptance target is added.

Focused command, log, projection, status-JSON and old-reader regressions pass
three ordinary and LI race repetitions. The existing event-ingress retry, WAL
recovery and hierarchy security regressions also pass three ordinary and LI race
repetitions: constructed sinks have nonempty diagnostic epochs while every
outcome, overflow marker, queue and identity count remains zero for spoofed or
received authority. No action-output file is created. Independent read-only
reviews report no material findings.

Full affected LI race suites pass processor, logstream and records,
eventanalysis, events/broadcast/protoadapter, status client and counter
compatibility. Supported non-CUDA build partitions, vet and LI implementation
exclusion pass. Management generation reproduces exactly. Manual checks and all
English, German and Catalan editions pass with all 6,661 current messages
translated; the existing gettext/mdBook version warning remains nonfatal.
Production/test source stays unchanged during final project verification.

Read-only follow-up keeps media-admission work separately scoped.
`learnedrules.Store` diagnostics also feed the `mediarules` compatibility view;
those projections share one actual store lifetime, distinct from session
control generations and leases. Other admission diagnostics have separate
controller, metadata, evidence and shadow owners. Some current fields also gate
evidence freshness/correlation, so checked published totals must be separated
from exact guard state before their arithmetic changes. Kernel/map counters and
per-CPU aggregation need their own lifetime and overflow evidence. No changes
or tests for these families are claimed in this increment.

The final serialized `make test` passes all-tag packages, integration and every
dedicated LI package. Both scoped notice/log items are complete: the plan now
contains 318 checked and 97 unchecked items. Broader cumulative-counter and
stage-accounting rows remain open. Production/test source stayed unchanged
through final project verification.

<a id="hc-22-admission-store-diagnostics"></a>

## Shared rule-store and metadata diagnostics

The shared learned-rule store now owns a constructor epoch and checked expiry,
stale-update, resync, candidate-overflow and capacity-refusal observations. Exact
maximum values remain exact; positive overflow clamps and sets a sticky marker.
Status reads are passive. Session changes, snapshot/delta updates, reconnects
and Close retain that diagnostic lifetime. The media compatibility view shares
these global totals and their metadata, while retaining VoIP-specific current
rule/endpoint gauges. These two views must never be added as separate totals.

Generic and legacy application reports publish the same source-store snapshot.
Processor projections preserve it independently of publisher-store metadata and
source heartbeat availability. Repeated reports replace observations rather
than add counts. Existing authenticated session, subscription and revision
validation still determines application authority; diagnostics cannot make a
report valid or ready. A missing report does not borrow the publisher's epoch.

Pending-metadata stores have a separate constructor-owned diagnostic group for
evictions, expiry, rejected observations, promotion misses, promotions and
selected reservation-refusal attempts. Clear retains the group and cumulative
counts; current retained metadata and selected/replay reservations remain exact
gauges. The group does not qualify kernel, evidence, shadow, controller or source
counters and does not alter matching, indexes, TTLs or configured limits.

Existing processor status and CLI JSON retain processor-local rule snapshots.
Hunter status/topology retain source application diagnostics, and native virtual
hunters retain metadata-store diagnostics. JSON, remote conversion and existing
TUI topology paths detach whole protobuf snapshots, including unknown fields.
Selected-hunter Nodes qualifies each owner independently of packet heartbeat
availability and labels matching media/learned epochs as nonadditive aliases.
No new processor-root topology fields or callback route are introduced.
Version 1 with a nonempty epoch qualifies zero and false; absent, empty-epoch
and future metadata stay unavailable. Diagnostic epochs do not replace control
generations, revisions, sequences, leases, readiness or freshness tokens.

Implementation and regression evidence:

- [x] [Shared store arithmetic and passive snapshots](../../internal/pkg/learnedrules/store.go), [actual five-boundary and lifetime regressions](../../internal/pkg/learnedrules/counter_qualification_test.go), and [shared media alias/gauge regressions](../../internal/pkg/mediarules/counter_qualification_test.go).
- [x] [Metadata owner and checked outcomes](../../internal/pkg/mediaadmission/metadata.go), [six-boundary, Clear, reservation and concurrency regressions](../../internal/pkg/mediaadmission/metadata_counters_test.go), and [same-snapshot native mapping](../../internal/pkg/admissiontelemetry/metadata_counters_test.go).
- [x] [Generic/legacy source application publication](../../internal/pkg/hunter/media_rules.go), [actual TLS report and joined reconnect regressions](../../internal/pkg/hunter/media_counter_publication_test.go), and [actual receiver, local/native, status and topology projection regressions](../../internal/pkg/processor/admission_counter_projection_test.go).
- [x] [Old-reader status/topology/application compatibility](../../internal/pkg/processorcount/admission_diagnostics_compatibility_test.go), [detached remote conversion](../../internal/pkg/remotecapture/admission_diagnostics_test.go), [detached JSON](../../internal/pkg/statusclient/admission_diagnostics_test.go), [TUI topology replacement](../../internal/pkg/tui/admission_diagnostics_test.go), and [bounded owner-qualified Nodes rendering](../../internal/pkg/tui/components/admission_diagnostics_test.go).

Broader cumulative-counter and stage-accounting work remains open. Controller,
evidence, shadow, LI and kernel/map families require their own lifetime and
overflow evidence; fields also used for conservative freshness/correlation guards
must retain exact authority independently of published totals. Analysis revision
remains `network-observations-v13`; no new performance acceptance target is added.

Focused shared-store, metadata-store, application publication, receiver/native
projection, compatibility and consumer regressions pass three ordinary and LI
race repetitions. Actual TLS generic and legacy reports retain source-store
ownership across joined reconnects. Independent read-only reviews report no
material findings. The existing bounded-status schema guard now permits only
the exact optional diagnostic metadata schema and still excludes selector/raw
error material, including unknown fields on that nested message.

Full affected LI race suites pass shared learned/media stores and wire adapters,
metadata admission, admission telemetry, capture admission integration, hunter
(45.897s), processor (168.723s), remote capture (3.183s), status client (1.225s),
counter compatibility, TUI (170.714s), components (119.805s) and affected
subpackages. The capture admission integration package passes (1.026s).
Supported non-CUDA build partitions, vet and LI implementation exclusion pass.
All three changed protobuf outputs reproduce exactly. Manual checks and all
English, German and Catalan editions pass with all 6,664 current messages
translated; the existing gettext/mdBook version warning remains nonfatal.
Production/test source remains frozen during final project verification.

The final serialized `make test` passes all-tag packages, integration
(119.744s) and every dedicated LI package. Both scoped rule-store/metadata items
are complete: the plan now contains 320 checked and 97 unchecked items. Broader
cumulative-counter and stage-accounting rows remain open. Production/test source
stayed unchanged through final project verification.

<a id="hc-22-controller-evidence-diagnostics"></a>

## Controller and evidence-reader diagnostics

Per-domain controller status now carries independent constructor epochs and
sticky positive-overflow observations for update errors, failed control writes,
completed recoveries from degradation and stale-owner update/removal refusals.
Exact maximum values remain exact. Configured domains do not share markers,
counts or epochs. Recovery, selector publication, reconciliation and Close
preserve the domain's lifetime; passive snapshots never create one. The existing
atomic status snapshot remains available during blocked backend I/O. Diagnostic
values do not change owner identity, desired/installed/confirmed generations,
backend operations, exact resource gauges, failure policy or recovery decisions.

Evidence-reader metadata qualifies only decoded records received, retained slots
overwritten, malformed records and unexpected read errors. It starts after
successful decision-reader construction, before the worker starts. Enforcing
mode without a reader, failed setup and literal/absent telemetry do not claim
measured-zero reader outcomes. Record/read-error handling preserves original
decode, correlation invalidation, redaction, retention and completeness
boundaries; expected reader closure is not an error. Close retains the final
epoch and cumulative totals. The group does not qualify kernel loss, clock-read
failures, sampling interval, retained/capacity gauges, shadow outcomes or
attribution/freshness state.

The neutral mapping publishes each same-owner snapshot through the existing
hunter collector and native source paths. Processor heartbeat storage and
hunter/native status/topology retain detached snapshots, and repeated reports
replace rather than add observations. Health-only reports retain the previous
snapshot; explicit older/unavailable stats clear the new metadata. Existing
JSON and remote conversion preserve unknown/future fields without interpreting
them. Bounded Nodes qualifies each group independently of source heartbeat
availability; version 1 plus nonempty epoch qualifies measured zero and false,
while absent, empty-epoch and future groups stay unavailable. Positive overflow
marks owner totals as lower bounds. No new processor-root topology fields or
callback routes are introduced.

Implementation and regression evidence:

- [x] [Controller checked outcomes](../../internal/pkg/mediaadmission/controller.go) and [actual four-boundary, domain-isolation, recovery/Close, gauge, snapshot and blocked-backend regressions](../../internal/pkg/mediaadmission/controller_counters_test.go).
- [x] [Evidence record and read-error boundaries](../../internal/pkg/capture/admissionintegration/evidence_counters.go), [actual reader construction](../../internal/pkg/capture/admissionintegration/status_linux.go), and [raw records, retention/redaction, all four overflow boundaries, absent/failed readers, Close and concurrent invalidation regressions](../../internal/pkg/capture/admissionintegration/evidence_counters_test.go).
- [x] [Independent neutral mapping regressions](../../internal/pkg/admissiontelemetry/controller_evidence_counters_test.go) and [real controller, collector, heartbeat, native status/topology and clearing regressions](../../internal/pkg/processor/admission_controller_evidence_test.go).
- [x] [Old-reader compatibility](../../internal/pkg/processorcount/admission_controller_evidence_compatibility_test.go), [detached JSON](../../internal/pkg/statusclient/admission_controller_evidence_test.go), [detached remote status/topology](../../internal/pkg/remotecapture/admission_controller_evidence_test.go), and [owner-qualified bounded Nodes rendering](../../internal/pkg/tui/components/admission_controller_evidence_test.go).

Broader cumulative-counter and stage-accounting rows remain open. Shadow,
attribution, LI and kernel/map families require separate lifetime and overflow
evidence. Fields also used for conservative freshness/correlation guards must
retain authority independently of diagnostic totals. Analysis revision remains
`network-observations-v13`; no new performance acceptance target is added.

Focused controller, evidence-reader, mapping/publication and consumer
regressions pass three ordinary and LI race repetitions. Actual controller
failure/recovery/stale-owner APIs and raw decision-record/read-error handlers
exercise the diagnostic boundaries. Reader tests cover retained-byte redaction,
ring-slot replacement, expected closure, failed/absent setup and correlation
invalidation; they do not qualify privileged live eBPF reader activation.
Independent read-only reviews check constructor ordering, authority/gauge
separation, detached publication and bounded rendering.

Management generation reproduces exactly. Manual checks and all English,
German and Catalan editions pass with all 6,666 current messages translated;
the existing gettext/mdBook version warning remains nonfatal. Production/test
source remains frozen during final broad verification.

Full affected LI race suites pass admission controller/metadata, capture
admission integration, telemetry mapping, hunter (41.386s), processor
(173.661s), receiver/native source subpackages, counter compatibility, status
client, remote capture, TUI (155.391s), components (114.935s) and affected
subpackages. Independent read-only reviews report no material findings.
Supported non-CUDA build partitions, vet and LI implementation exclusion pass.
CUDA hardware/backend and privileged live eBPF activation remain unqualified by
these checks. Production/test source stayed frozen through broad verification.

The final serialized `make test` passes all-tag packages, integration
(124.732s) and every dedicated LI package. Both scoped controller/evidence-reader
items are complete: the plan now contains 322 checked and 97 unchecked items.
Broader cumulative-counter and stage-accounting rows remain open.
Production/test source stayed unchanged through final project verification.

<a id="hc-22-media-shadow-diagnostics"></a>

## Media-attribution and shadow diagnostics

Missing-media diagnostic owners now carry constructor epochs and sticky
positive-overflow observations for attributed-media observations, rejected
tracking attempts, emitted alerts and unavailable-attribution observations.
Exact maximum values remain exact. A separate checked atomic diagnostic count
is published for unavailable attribution; the existing freshness generation
continues to advance and cannot freeze when that diagnostic total saturates.
Successful verified attribution and expectation changes retain their existing
freshness behavior. Alert references, rate limiting, revisions, tracked-call and
expectation/uncertainty gauges remain independent. Finalization retains counts
and epoch, and reads never create or renew an owner.

Sampled shadow owners have independent metadata for nine existing cumulative
outcomes. Stored outcomes and packet-pressure counts use checked arithmetic.
Snapshot composition checks maintenance refusals plus nonblocking pressure;
its derived overflow observation is passive and remains sticky because neither
component decreases. Pending identities and owner histories remain current
gauges. Per-entry diagnostic sample multiplicity is separate from bounded
zero/one/many uniqueness guards; classification still requires exactly one
sample, capture observation and verified attribution. Duplicate evidence cannot
wrap back to uniqueness. Incomplete/ambiguous totals preserve sample units,
including conservative lower bounds after diagnostic overflow.

Pressure still invalidates evidence on every refused eligible observation,
even after its diagnostic count caps. Evidence generations and loss times,
owner/publication revisions, exact frame identity, domain isolation, sampling,
configured quotas, late-evidence rules and settlement/retirement windows retain
their existing semantics. Kernel/map loss, clock failures, reader/controller/
metadata diagnostics and source packet overflow are separate populations. These
sampled outcomes overlap and are not unique packet-loss totals or authority to
attribute, capture, renew a lifetime or recover control.

Existing neutral mapping, hunter collectors, heartbeat storage and native
source publication retain each owner snapshot through processor status and
hunter topology. Repeated reports replace observations rather than add totals;
whole snapshots detach unknown/future protobuf fields. Explicit older or
unavailable stats clear new owner metadata without borrowing another owner's
epoch. Bounded Nodes qualifies each group independently of source heartbeat
availability. Version 1 plus a nonempty epoch qualifies measured zero and false;
absent, empty-epoch and future metadata remain unavailable. No new callback
route or processor-root topology field is introduced.
Operational scope state/details precede top-level cumulative summaries; the
unchanged hidden-update presentation test and a dedicated ordering regression
preserve admission-state visibility in a 30-line viewport.

Implementation and regression evidence:

- [x] [Missing-media diagnostic owner](../../internal/pkg/mediaadmission/status.go), with [actual four-boundary, nonblocking pressure, continued freshness, alert/reference/gauge, lifetime and snapshot regressions](../../internal/pkg/mediaadmission/diagnostic_counters_test.go).
- [x] [Shadow outcomes and separate uniqueness state](../../internal/pkg/mediaadmission/shadow_correlator.go), with [actual nine-boundary, multiplicity/composite overflow, continued pressure invalidation, classification, quota/domain, expiry and passive snapshot regressions](../../internal/pkg/mediaadmission/shadow_counters_test.go).
- [x] [Independent thirteen-field mapping](../../internal/pkg/admissiontelemetry/media_shadow_counters_test.go) and [actual leaf outcomes through collector, receiver/native status/topology, report replacement and finalization](../../internal/pkg/processor/admission_media_shadow_test.go).
- [x] [Old-reader compatibility](../../internal/pkg/processorcount/admission_media_shadow_compatibility_test.go), [detached JSON](../../internal/pkg/statusclient/admission_media_shadow_test.go), [detached remote status/topology](../../internal/pkg/remotecapture/admission_media_shadow_test.go), and [owner-qualified bounded Nodes rendering](../../internal/pkg/tui/components/admission_media_shadow_test.go).

Broader cumulative-counter and stage-accounting work remains open, including
separately scoped LI, signaling duplicate/replay, clock and kernel/map families.
Analysis revision remains `network-observations-v13`; no new performance
acceptance target is added.

Focused missing-media, shadow, mapping/publication and consumer regressions
pass three ordinary and LI race repetitions. Existing arrival-order, sampling,
duplicate, domain/capacity, late-evidence, pressure and missing-alert cases also
pass. Independent read-only reviews report no material findings. The composed
publication fixture uses real leaf outcomes, collector and receiver methods,
and a native source provider; it does not exercise physical capture or an
mTLS heartbeat connection. Old-reader tests exercise protobuf encoding and
unknown-field retention separately.

Management generation reproduces exactly. Manual checks and all English,
German and Catalan editions pass with all 6,668 current messages translated;
the existing gettext/mdBook version warning remains nonfatal. Production/test
source remains frozen during final broad verification.

Full affected LI race suites pass media admission, capture admission
integration, telemetry mapping, hunter (41.279s), processor (176.518s),
receiver/native source and affected subpackages. Final consumer race suites
pass counter compatibility, remote capture, status client, TUI (94.111s),
components (70.875s) and affected subpackages. Qualification includes the
unchanged hidden-update presentation assertion and the new state-before-summary
regression. Supported non-CUDA build partitions, vet and LI implementation
exclusion pass against the final ordering. CUDA hardware/backend and privileged
live capture remain outside these checks. Production/test source stayed
unchanged during final project verification.

The final serialized `make test` passes all-tag packages, integration
(127.143s) and every dedicated LI package. Both scoped media-attribution/shadow
items are complete: the plan now contains 324 checked and 97 unchecked items.
Broader cumulative-counter and stage-accounting rows remain open.
Production/test source stayed unchanged through final project verification.

<a id="hc-22-signaling-clock-diagnostics"></a>

## Signaling and session-clock diagnostics

Each signaling bridge now owns an epoch and sticky positive-overflow
observation for five existing cumulative counts. Duplicate singleton-header
groups retain their parsed-local-message units, including retransmissions;
malformed RSeq/RAck flags count their existing message groups. Exact maximum
values remain exact. Unrecorded retired-proof outcomes now belong to the bridge
rather than the releasable history structure, so expiry, call retirement and
Close cannot erase their cumulative total or owner metadata.

Proof cleanup publishes uncertainty after release. Each history map is cleared
only after its own reservation class is successfully released. A partial
failure preserves the failed class, remaining reservation and guard state,
and original error, while final exact-history gauges reflect actual released
ownership. Diagnostic saturation does not change proof generation exhaustion,
invalid-through/cutoff tokens, protection deadlines, lifetime identities, CSeq
bounds, capacities or replay/recovery decisions. Active unknown-call/reason
counts, proof-history usage, configured bounds and remaining degraded time stay
independent of cumulative qualification.

Monotonic-clock failures now belong to one successfully initialized supported
capture session, replacing process-global baseline subtraction. Every production
selection/lifetime, publication, observed/attributed/finalized, reader/error and
maintenance clock read uses the session's immutable reader. Counts load before
their sticky marker, and every failed syscall returns zero regardless of
counter saturation. Temporal refusal and loss invalidation retain their
existing zero-evidence behavior. Independent concurrent sessions cannot share
failures. Enforcing setup owns this group even without a reader; shadow setup
creates independent clock and reader groups after successful setup. Disabled,
failed, absent/literal and non-Linux shim observations remain unqualified.
Close retains the owner and cumulative count.

Neutral mapping qualifies only the clock-error scalar and the five signaling
outcomes. Existing hunter/native status, topology, JSON and remote conversion
retain detached metadata, including future/unknown protobuf fields. Repeated
reports replace observations rather than add counts, health-only heartbeats
retain observations, and explicit old/unavailable snapshots clear new groups.
Bounded Nodes keeps operational scope state and exact replay gauges ahead of
diagnostic summaries. Version 1 plus nonempty epoch qualifies zero and false;
absent, empty-epoch or future metadata stays unavailable. Other source,
controller, reader, metadata, media, shadow and kernel populations remain
separate; neither new group supplies replay, capture or temporal authority.

Implementation and regression evidence:

- [x] [Bridge signaling arithmetic and publication](../../internal/pkg/voip/admission/uncertainty_status.go), [retired-proof recording and exact cleanup](../../internal/pkg/voip/admission/lifetime_proof.go), and [actual five-boundary, parsed-header, pressure/recovery, expiry/Close, partial-release, domain/owner and snapshot regressions](../../internal/pkg/voip/admission/signaling_counters_test.go).
- [x] [Session clock ownership and syscall handling](../../internal/pkg/capture/admissionintegration/monotonic_linux.go), [all production hook publication](../../internal/pkg/capture/admissionintegration/status.go), [reader/error clock routing](../../internal/pkg/capture/admissionintegration/evidence_counters.go), [actual failure/zero/maximum/overflow, independent-session, conversion, availability, Close and projection regressions](../../internal/pkg/capture/admissionintegration/monotonic_linux_test.go), and [updated actual reader/correlation regressions](../../internal/pkg/capture/admissionintegration/evidence_counters_test.go).
- [x] [Independent six-field mapping](../../internal/pkg/admissiontelemetry/signaling_clock_counters_test.go) and [actual parsed-SIP bridge through controller/collector, receiver/native status/topology, detached report replacement and Close](../../internal/pkg/processor/admission_signaling_clock_test.go).
- [x] [Old-reader compatibility](../../internal/pkg/processorcount/admission_signaling_clock_compatibility_test.go), [detached JSON](../../internal/pkg/statusclient/admission_signaling_clock_test.go), [detached remote status/topology](../../internal/pkg/remotecapture/admission_signaling_clock_test.go), and [independent bounded Nodes rendering and unchanged viewport assertions](../../internal/pkg/tui/components/admission_signaling_clock_test.go).

Broader cumulative-counter and stage-accounting work remains open, including
separately scoped LI and kernel/map diagnostics and loss-change detection.
Analysis revision remains `network-observations-v13`; no new performance
acceptance target is added.

Focused ordinary and LI race checks pass three repetitions for signaling,
session-clock, telemetry/publication and compatibility/consumer regressions.
The signaling fixture follows actual parsed SIP headers through the bridge,
controller, hunter collector and existing receiver/native publication. Its
clock count is a typed fixture; separate session-clock tests inject actual
syscall failures through hooks/readers, status and protobuf mapping. Positive
replay-refusal and overflow cases are exercised separately at the leaf and
mapping boundaries. These checks do not claim physical capture or mTLS RPC
coverage. Independent source reviews found no material issues.

Full affected LI race suites pass signaling/media admission, capture admission
integration, telemetry, hunter, processor and affected subpackages. Consumer
race suites pass counter compatibility, status client, remote capture, TUI and
affected subpackages. Supported non-CUDA build partitions, vet and LI
implementation exclusion pass. A narrow non-Linux clock-shim compile passes;
it is not a full alternate-platform build. CUDA hardware and privileged live
capture remain outside these checks.

Management generation reproduces exactly. Manual checks and every English,
German and Catalan edition pass with all 6,670 current messages translated;
the existing gettext/mdBook version warning remains nonfatal. Production/test
source remains unchanged during final project verification.

The final serialized `make test` passes all-tag packages, integration
(128.828s) and every dedicated LI package, including X1 schema checks. Both
scoped signaling/session-clock items are complete: the plan now contains
326 checked and 97 unchecked items. Broader cumulative-counter and
stage-accounting rows remain open. Production/test source stayed unchanged
through final project verification.

<a id="hc-22-li-delivery-diagnostics"></a>

## LI delivery-client and destination-queue diagnostics

One constructor-owned epoch now qualifies each delivery client's cumulative
outcomes, with independent epochs for each actual destination queue. Checked
arithmetic covers successful asynchronous enqueue calls, local write completion,
failed/dropped destination copies, retry attempts, dropped bytes, reason counts
and bytes, and uncertain-write observations. Queue-owned diagnostics also retain
eviction counts and X3 expiry outcomes. Enqueue calls remain per successful
asynchronous call/admission, including a successful call with no eligible
destinations; they are not destination-copy counts. Eviction counters still count
actual old entries evicted, not every refused arrival. Terminal once-only CAS
continues to own each finalized result and payload release.

Client cumulative scalars, reason maps and sticky saturation share the existing
short outcomes barrier; queue snapshots use the existing queue lock. No
journal, completion or transport callback runs under either counter barrier,
and helpers do not hold both owner locks together. Zero and exact maximum remain
exact. Positive overflow clamps diagnostics while preserving exact queue depth,
logical/physical/in-flight bytes, reservations, capacities, first-drop times,
ages and error/success timestamps. Task/call authorization, revocation joins,
expiry, sequence allocation, retry/backoff and journal custody remain unchanged.

Client totals survive destination removal and stop, retaining retired queue
work. Reconnects and retries retain the queue owner; removing and recreating a
queue gives it a fresh epoch, and late work against an old queue cannot modify
the replacement queue. Client totals are not reconstructed by summing current
queues. Journals, connection/keepalive observations and encoding counters remain
separate owners and are not qualified by this metadata.

The additive management fields qualify only existing client outcome fields and
queue outcome fields. Processor status uses the same typed snapshots without
borrowing metadata from connection-manager entries. A known connection without
a queue remains unqualified for queue outcomes. Status JSON now clones the
whole delivery message, preserving independent future/unknown fields and detached
maps, journals and keepalive observations. Metadata version 1 and a nonempty
epoch qualify measured zero and false; missing, empty-epoch or future metadata
remains unavailable. These local observations never establish receiver acceptance
or capture/delivery authority.

Implementation and regression evidence:

- [x] [Client/queue checked arithmetic and recording](../../internal/pkg/li/delivery/client_counters.go), [existing outcome/publication sites](../../internal/pkg/li/delivery/client.go), [prepared X3 enqueue](../../internal/pkg/li/delivery/client_revocation.go), and [maximum/overflow/zero, terminal custody, fanout/eviction/refusal, queue replacement, late-owner, concurrent snapshot and detached-map regressions](../../internal/pkg/li/delivery/client_counters_test.go).
- [x] [Independent management qualification and detached maps](../../internal/pkg/processor/processor_li_delivery_stats.go) and [typed full-field mapping plus actual client/status-wire overflow, retry, removal and replacement publication](../../internal/pkg/processor/processor_li_delivery_counters_test.go).
- [x] [Whole-message JSON detachment and independent availability](../../internal/pkg/statusclient/li_delivery_counters_test.go) and [old-reader exact field-23/37 status roundtrip](../../internal/pkg/processorcount/li_delivery_counters_compatibility_test.go).

Maximum/overflow projection tests use typed snapshots; leaf tests seed private
counts before exercising the existing recording boundaries. The actual client
publication fixture uses pre-start bounded queues and an intentionally unavailable
private loopback TLS endpoint to produce real overflow and retries, then calls
status publication and protobuf serialization directly. It does not claim an
mTLS management RPC, MDF acceptance, physical capture, kernel overflow or a full
LI qualification. Independent implementation/consumer reviews found no material
issues. Broader cumulative-counter and stage-accounting rows remain open,
including connection, keepalive, journal, encoding and kernel/map families.
Analysis revision remains `network-observations-v13`; no performance acceptance
target or configured resource limit is introduced.

Focused leaf tests pass in LI and all+LI builds with three race repetitions;
focused processor publication passes three all+LI race repetitions. Ordinary
and LI compatibility/JSON race checks pass three repetitions, and full affected
consumer race suites pass. Source reviews found no material implementation or
projection issues. Management generation reproduces exactly.

Supported non-CUDA build partitions, vet and LI implementation exclusion pass.
Manual checks and every English, German and Catalan edition pass with all
6,672 current messages translated; the existing gettext/mdBook version warning
remains nonfatal. CUDA hardware, privileged live capture and MDF receiver
acceptance remain outside these checks. Production/test source stays frozen
through final broad verification.

Full affected all+LI race suites pass every LI package, delivery (88.037s),
processor (170.998s) and affected processor subpackages. Source/test files
remain unchanged across focused checks, affected suites and supported build/vet
qualification. The serialized final project suite is recorded below when
complete.

The final serialized `make test` passes all-tag packages, integration
(127.567s) and every dedicated LI package. The scoped delivery-client/queue
item is complete: the plan now contains 327 checked and 97 unchecked items.
Broader cumulative-counter and stage-accounting rows remain open. Frozen
production/test hashes remain unchanged through final project verification.

<a id="hc-22-li-connection-diagnostics"></a>

## LI connection and keepalive diagnostics

Destination-state construction now creates independent connection, X2 keepalive
and X3 keepalive diagnostic epochs. Seven connection totals and nine totals per
interface use checked arithmetic under the existing destination mutex. Exact
maximum is still exact; positive overflow clamps and sets only that owner's
sticky lower-bound marker. Association replacement and endpoint updates retain
the destination state and its three owners. Remove/re-add or a new manager
creates fresh owners; reads and literal snapshots cannot claim measured zero.
Keepalive snapshot refresh retains cumulative counts and metadata while
refreshing its existing configuration, timestamps and reconnect reason.

Successful replacement accounting no longer compares published reconnect and
disconnect totals. Two fixed private per-interface pairing tokens record each
enabled-interface invalidation and are consumed by successful replacement
associations. Initial associations remain excluded. Checked token overflow
cannot wrap to apparent absence and marks only interface diagnostics; if debt
caps, the published reconnect count reaches its lower bound before that debt
can drain. This diagnostic pairing does not control transport, ACK acceptance,
connection membership, liveness or retry scheduling. Exact sequence/outstanding
ACK maps, timestamps, timeout/backoff decisions, successful-write thresholds,
generations, pool/resource ownership and live connection gauges remain separate.

Additive management metadata qualifies only the three existing published
connection outcome fields and five existing keepalive outcome fields per
interface. Other leaf totals retain their existing typed API exposure; this
increment adds no scalar population to the wire. Processor merging leaves
client/queue counts and metadata untouched. Manager-only destinations can
publish connection/interface owners without queue ownership, and manager removal
clears those groups while retaining a separately owned queue observation.
Whole-delivery JSON cloning preserves detached future/unknown metadata and
independent destination/interface observations. Version 1 with a nonempty epoch
qualifies zero and false; absent, empty-epoch and future metadata remains
unavailable. Enabled flags stay configuration rather than availability claims.
These diagnostics establish neither MDF acceptance nor delivery authority.

Implementation and regression evidence:

- [x] [Connection/interface arithmetic and private pairing](../../internal/pkg/li/delivery/destination_counters.go) and [existing recording, ACK, replacement and snapshot sites](../../internal/pkg/li/delivery/destination.go), plus [all seven/nine boundary, maximum/overflow/zero, independent-interface ACK authority, pairing-after-cap, lifecycle, passive/concurrent snapshot and backoff controls](../../internal/pkg/li/delivery/destination_counters_test.go).
- [x] [Independent same-snapshot connection/interface projection](../../internal/pkg/processor/processor_li_delivery_stats.go) and [typed full-field merge plus actual manager failure/status-wire, endpoint-update, remove/re-add and independent queue lifetime regressions](../../internal/pkg/processor/processor_li_connection_counters_test.go).
- [x] [Detached JSON and independent metadata populations](../../internal/pkg/statusclient/li_connection_counters_test.go) and [old-reader exact field-38/13 roundtrip retaining earlier owners](../../internal/pkg/processorcount/li_connection_counters_compatibility_test.go).

Maximum/overflow projection uses typed snapshots. The actual manager publication
fixture induces a real failed connection against private loopback listeners and
calls status and serialization directly. Positive keepalive outcomes in this
fixture are typed, not a claim of live ACK exchange or an mTLS management RPC.
Leaf recording and ACK behavior are qualified separately. Independent source and
projection review found no material issues. Journals, encoding and kernel/map
counter families and broader stage-accounting rows remain open. Analysis revision
stays `network-observations-v13`; no performance acceptance gate, configured
resource limit or authorization/expiry contract changes.

Focused normal leaf tests pass; final LI and all+LI leaf race tests pass three
repetitions, including both-interface malformed-ACK and runtime-replacement
controls. Processor publication passes three all+LI race repetitions, and
ordinary/LI compatibility and JSON race checks pass three repetitions. Full
affected consumer race suites pass. Management generation reproduces exactly.

Manual checks and every English, German and Catalan edition pass with all
6,674 current messages translated; the existing gettext/mdBook version warning
remains nonfatal. Final production/test source is frozen for broad verification. No physical capture, privileged kernel or MDF acceptance claim
is made by these checks.

Final leaf-test review found no material issues. The full nine-boundary
keepalive matrix uses X2; X3 has independent-owner and malformed-ACK/runtime
replacement controls. Association membership fixtures use closable TLS wrappers,
while connect-success, sent-probe and inbound-ACK-write cases use real loopback
TLS. Saturation is seeded near the maximum before actual recording boundaries;
these tests do not generate 2^64 operations.

Full affected all+LI race suites pass every LI package, delivery (64.428s),
processor (152.978s) and affected processor subpackages. Supported non-CUDA
build partitions, vet and LI implementation exclusion pass. Final frozen
source/test hashes remain unchanged. The serialized full project test result
is recorded below when complete.

The final serialized `make test` passes all-tag packages, integration
(124.953s) and every dedicated LI package. The scoped connection/keepalive
item is complete: the plan now contains 328 checked and 97 unchecked items.
Broader cumulative-counter and stage-accounting rows remain open. Final frozen
production/test hashes stayed unchanged through project verification.

<a id="hc-22-li-owner-diagnostics"></a>

## LI encoding, policy, direction and journal diagnostic owners

Existing process-global encoding/lifecycle and policy counters now have two
independent process-lifetime epochs and checked Add/Load wrappers. The wrappers
preserve every original recording site, including SIP/RADIUS encoding, ordered
X3 completion, direct lifecycle finalization and policy evaluation. Per-owner
snapshots hold only the short diagnostic barrier; warning timestamp CAS,
sequencing, task/call admission, deferred encoding and callbacks retain their
existing behavior. Replacing a Processor or LI runtime cannot falsely reset
these process totals. Buffered discards keep their existing entry/copy units,
not unique packet-loss units.

Media-direction diagnostics belong to a separate resolver lifetime. Three
existing totals use checked atomic arithmetic under a short diagnostic barrier;
Stats follows the fixed resolver-mutex then diagnostic-mutex order. Nil/literal
observations stay unqualified. ClearCall, ClearXID, expiry and Close retain counts;
a new resolver gets a fresh epoch. Cached SSRC verdicts do not become new
resolutions. Exact CallsTracked, TTL, capacity, cache/SSRC ownership and direction
selection remain unchanged. Only the two existing direction wire fields receive
resolver qualification; the private refusal total adds no scalar to management.

Journals begin diagnostic ownership only after fallible runtime activation and
immediately before launching workers. This covers direct/prepared legacy and
shared segmented launch. Read-only/offline, failed and not-yet-activated owners
remain unqualified; Close preserves the final snapshot. Existing rejection,
expiry and revocation occurrences now saturate. Uncertain persistence operations
remain first-fault-bounded int observations with unchanged increments. Recovery
reconstructs exact retained custody and authority independently of fresh runtime
totals; terminal replay controls are not recounted. Runtime epochs never replace
durable journal UUIDs, state incarnations, IDs, highwaters, leases, sequence
checkpoints or replay revisions. Occupancy/capacity arithmetic, approved/retained
aliases, replay eligibility, fault fencing and on-disk formats remain unchanged.

Additive management metadata qualifies exactly five groups: process encoding,
process policy, resolver direction, X2 journal and X3 journal. Policy graph gauges,
source RTP ownership/inheritance, manager provenance, journal custody gauges,
storage transactions and earlier delivery/queue/connection/keepalive owners stay
separate. Metadata version 1 and a nonempty epoch qualify zero and false; missing,
empty-epoch and future metadata remain unavailable. Exact maximum stays exact;
positive overflow clamps and sets only its owner's sticky lower-bound marker.
JSON now includes existing IRI policy statistics, and whole-message encoding,
policy and delivery clones preserve detached future/unknown fields. Diagnostic
publication supplies no authorization, delivery acceptance or receiver ACK.

Implementation and regression evidence:

- [x] [Process owner/barrier implementation](../../internal/pkg/processor/processor_li_counters.go), [unchanged lifecycle/encoding publication sites](../../internal/pkg/processor/processor_li.go), [all eleven wrapper boundaries, lifecycle/no-op/warning-clock, owner-replacement and concurrent snapshot controls](../../internal/pkg/processor/processor_li_counters_test.go), and [actual TLS X2 sequence advancement at cap, policy suppression/stale-generation refusal and journal refusal/reopen publication](../../internal/pkg/processor/processor_li_owner_publication_test.go).
- [x] [Resolver arithmetic, ownership and snapshot locking](../../internal/pkg/li/mediadirection.go) and [actual three-counter maximum/overflow/zero, cache/unknown/ambiguity/capacity, slot reuse, lifetime and concurrency regressions](../../internal/pkg/li/mediadirection_counters_test.go).
- [x] [Journal activation/arithmetic](../../internal/pkg/li/delivery/journal_counters.go), [shared segmented worker launch](../../internal/pkg/li/delivery/journal_segment_linux.go), [prepared legacy activation](../../internal/pkg/li/delivery/journal_preflight.go), [terminal occurrence recording](../../internal/pkg/li/delivery/journal_control_linux.go), and [legacy/X2/X3 rejection, concurrency, terminal duplicate/recovery, activation, fault fence, held custody and fresh runtime regressions](../../internal/pkg/li/delivery/journal_counters_test.go).
- [x] [Journal projection preserving custody aliases](../../internal/pkg/processor/processor_li_delivery_stats.go), [five-group detached JSON and optional policy projection](../../internal/pkg/statusclient/li_owner_counters_test.go), and [old-reader exact encoding-16/17, policy-7, journal-15 compatibility retaining older owners](../../internal/pkg/processorcount/li_owner_counters_compatibility_test.go).

Maximum fixtures seed counts near the boundary. The wrapper table exercises
checked recording, not every actual encoder error branch. Separate production
fixtures deliver real TLS-backed X2 products with sequence 0/1 while the count
caps, refuse actual policy suppression/stale-generation evaluations without
allocating sequences or changing graph gauges, and project actual journal
refusal/reopen snapshots. Typed journal maximum mapping is separate. Journal
terminal tests cover legacy revocation and segmented X3 revocation/explicit
Expire, including duplicates and recovered controls; they do not rerun every
natural-expiry scheduler path or a crash matrix. Actual uncertainty faults
exercise the existing first-fault fence and recovered held custody. No management
mTLS RPC or MDF product acceptance is inferred from direct status/wire tests.
Independent source, authority and projection reviews found no material issues.

Broader cumulative-counter and stage-accounting rows remain open, including
separately scoped per-Processor RADIUS diagnostics, manager/source provenance,
administrative owners and kernel/map loss-change accounting. Analysis revision
stays `network-observations-v13`; this adds no performance acceptance gate or
configured resource-limit change.

Focused journal and resolver race checks pass three repetitions, as do actual
processor encoding/policy/journal publication and consumer compatibility/JSON
checks. The processor fixture preserves X2 sequence advancement at saturation
and refuses stale/suppressed policy evaluations without allocating sequences.
Independent source, authority and projection reviews found no material issues.
Management generation reproduces exactly.

Full affected all+LI race suites pass every LI package, delivery (106.343s),
processor (158.833s) and affected processor subpackages; full consumer race suites
also pass. Supported non-CUDA build partitions, vet and LI implementation
exclusion pass. Manual checks and all English, German and Catalan editions pass
with all 6,677 current messages translated; the existing gettext/mdBook version
warning remains nonfatal.

The final serialized `make test` passes all-tag packages, integration (122.059s)
and every dedicated LI package. Frozen production/test hashes remain unchanged
through final verification. The two scoped owner items are complete: the plan
now contains 330 checked and 97 unchecked items. Broader cumulative-counter and
stage-accounting rows remain open. These checks make no physical capture,
privileged kernel, CUDA, management-RPC or MDF acceptance claim.


<a id="hc-22-li-manager-diagnostics"></a>

## LI manager and private RADIUS diagnostic owners

Four manager groups start independent diagnostic epochs in NewManager and
retain them through task/filter churn, startup retry, reconciliation and Stop.
Fresh managers create fresh runtime diagnostics; nil/literal and non-LI
observations do not gain epochs by being read. Inherited filter rejection and
successful repair increments use short diagnostic barriers; startup and
reconciliation publish counts and metadata in immutable snapshots under existing
snapshot serialization. Diagnostic locks never cover callbacks or I/O.

Checked increments keep exact maximum exact and clamp positive overflow with a
sticky owner-local marker. Startup's displayed next-attempt ordinal cannot wrap.
Reconciliation warning suppression uses prior snapshot presence rather than a
capped attempt total. Only attempts and warning suppression are cumulative there;
per-attempt failure populations, bounded sanitized details, truncation and orphan
flags remain current observations. Definition metadata qualifies repairs only,
not current incomplete/pull-only/conflict/window gauges. No durable formats,
state incarnations, task generations, replay confirmation, orphan streaks,
filters, task leases, correlation, resource limits or authority changes.

Additive management fields qualify only inherited provenance refusals
(LIEncodingStats18, scalar15), startup attempts (LIStartupSyncStats6, scalar2),
reconciliation attempts/warning suppression (LIReconciliationStats13, scalars3/12)
and definition repairs (LIDefinitionStats7, scalar6). Existing process encoding,
resolver, policy, source RTP and delivery/journal owners remain independent.
Inherited refusals count existing rejected filter occurrences, potentially several
on one RTP packet, not unique packet loss. Status JSON clones complete
administrative subtrees, including bounded failure entries and unknown backing.
Version 1 plus nonempty epoch qualifies measured zero and false saturation;
missing, empty-epoch and future metadata remain unavailable.

Private RADIUS diagnostics instead belong to an LI-enabled Processor constructor,
independently of its manager, replaceable allocator and process-wide encoding
owners. All seven existing callback/PDU totals use checked additions under
radiusLIMu. The existing periodic/final structured log reports version, epoch,
saturation and counts together; logging does not create ownership or change the
report clock. Shutdown and allocator replacement preserve that lifetime. Disabled,
non-LI and literal owners remain unqualified. No private RADIUS wire scalar is
added. Different callback/PDU and destination-copy populations retain their
existing units; overlapping process encoding outcomes must not be summed.

Implementation and regression evidence:

- [x] [Manager diagnostic barriers](../../internal/pkg/li/manager_diagnostic_counters.go), [constructor, inherited refusal and successful push repair](../../internal/pkg/li/manager.go), [startup attempt and retry ordinal](../../internal/pkg/li/startup_sync.go), [snapshot publication and prior-publication sentinel](../../internal/pkg/li/snapshot_sync.go), [successful pull repair and exact gauges](../../internal/pkg/li/definition_convergence.go), and [actual recording/authority/lifetime/concurrency controls](../../internal/pkg/li/manager_diagnostic_counters_test.go).
- [x] [Processor constructor](../../internal/pkg/processor/processor.go), [LI-enabled private owner](../../internal/pkg/processor/processor_radius_counters_li.go), [non-LI unavailability](../../internal/pkg/processor/processor_radius_counters_stub.go), [checked private arithmetic](../../internal/pkg/processor/processor_radius_counters.go), [all existing RADIUS callback/log sites](../../internal/pkg/processor/processor_radius_li.go), and [actual seven-population boundary, lifecycle, log and concurrent refusal controls](../../internal/pkg/processor/processor_radius_counters_test.go).
- [x] [Independent processor mapping](../../internal/pkg/processor/processor_li.go), [typed maximum mapping versus actual public repair/provenance status/wire](../../internal/pkg/processor/processor_li_manager_counters_test.go), and [actual pending-to-success ADMF startup with loopback management status](../../internal/pkg/processor/processor_li_startup_test.go).
- [x] [Whole-message administrative JSON clones](../../internal/pkg/statusclient/json.go), [four independent owner, exact latest-state and detached future/unknown JSON controls](../../internal/pkg/statusclient/li_manager_counters_test.go), and [older-reader exact four-field compatibility retaining previous owner metadata](../../internal/pkg/processorcount/li_manager_counters_compatibility_test.go).

Near-maximum fixtures seed existing diagnostic values before actual recording;
they do not generate 2^64 operations. Manager leaf tests exercise real HTTP startup
failure/recovery, actual periodic reconciliation preserving two-poll orphan
removal after cap, both pull and push repair boundaries, and inherited refusal
followed by valid same-call authorization. Private RADIUS tests invoke actual
callbacks for all seven outcomes, including allocation/encoder/queue refusal and
successful encoding/enqueue after cap; selected allocation cases inject an
allocator. Existing actual TLS/error/pressure and task-change controls also pass.

Processor extreme-value mapping uses typed neutral snapshots, separately from
actual public repair/provenance operations and status/wire publication. The
startup fixture uses authenticated encrypted local state, real HTTP ADMF and an
insecure loopback management RPC; it asserts pending/success and independent
startup/reconciliation ownership without claiming mTLS. Consumer tests retain
32-entry failure details, future metadata and unknown wire bytes in detached
clones and deterministic old-reader round trips. Independent source, authority
and projection reviews found no material issues.

Other Manager/X1 error families, source ownership and kernel/map loss-change
accounting remain separate work. Broader cumulative-counter and stage-accounting
rows remain open. Analysis revision stays `network-observations-v13`; no new
performance acceptance gate, hardware qualification or resource-limit change.

Focused manager race checks pass three repetitions, including real startup
recovery, post-cap two-poll orphan removal, both successful repair sites and
valid provenance after refusal. Private RADIUS focused normal and all+LI race
checks pass, with three race repetitions covering seven actual callback
populations, allocator replacement, shutdown, logs and concurrent refusal
snapshots. Processor typed/extreme and actual repair/provenance/startup
publication passes three all+LI race repetitions. Ordinary and all+LI consumer
compatibility/JSON race checks also pass three repetitions. Independent source,
authority and projection reviews found no material issues.

Full affected all+LI race suites pass every LI package, delivery (117.254s),
processor (165.089s) and affected processor subpackages. Full consumer race
suites pass. Supported non-CUDA build partitions, vet and LI implementation
exclusion pass. Management generation reproduces exactly. Manual checks and
English, German and Catalan editions pass with all 6,680 current messages
translated; the existing gettext/mdBook version warning remains nonfatal.
Frozen production/test hashes remain unchanged. The final serialized project
suite result is recorded below when complete.

The final serialized `make test` passes all-tag packages, integration (120.155s)
and every dedicated LI package. Frozen production/test hashes remain unchanged
through final project verification. Both scoped manager/private RADIUS items
are complete: the plan now contains 332 checked and 97 unchecked items. Broader
cumulative-counter and stage-accounting rows remain open. These checks make no
physical capture, privileged kernel, CUDA or MDF receiver-acceptance claim.


<a id="hc-22-li-x1-observation-diagnostics"></a>

## Native LI source aliases and local X1 diagnostic owners

LIEncodingStats.source_counters (field 19) qualifies only existing fields 12–14:
unresolved RTP ownership, ambiguous ownership and suppressed identity
inheritance. One native source snapshot supplies all three values and its epoch
and known saturation marker. This is an alias of the existing native source/run
group also exposed by the virtual hunter. It neither adds counters nor resets
owners, and shared overflow can originate in other source diagnostics. The
three overlapping outcomes cannot be summed into unique packet loss. Process,
resolver, manager and per-hunter remote diagnostics retain independent scopes.
Nil/remote receipt and unknown-marker/empty-epoch sources do not acquire capture
qualification; existing unqualified scalar values are preserved.

The source group retains the existing version-1/nonempty-epoch wire contract:
qualified zero and false saturation differ from absent, empty-epoch or future
metadata. Source maximum/overflow arithmetic was already checked at actual
recording boundaries. Publication changes only map that existing observation;
selection, call ownership, captured bytes, queues, losses and flow control remain
unchanged. Existing complete JSON cloning also detaches the new metadata and its
future/unknown wire backing. A central receipt source does not invent a fleet
attribution total from its local zeros.

The manager's five remaining active processing diagnostics share one separate
NewManager lifetime and short snapshot barrier: processed inputs, matched
observations, lookup errors, rejected combinations and stale RADIUS owner
references. Existing generic matching counts one matched input; RADIUS matching
counts distinct admitted tasks, possibly several for one input. Task/filter
changes, reconciliation and Stop retain the owner. The stop log qualifies its
existing three populations with version/epoch/saturation metadata from one
snapshot. Dormant legacy X2/X3 sent fields have no production increment and remain
explicitly outside qualification. Existing inherited, startup, reconciliation
and repair owners stay independent. No diagnostic lock covers authority locks,
callbacks or external work.

X1 client diagnostics begin only after successful construction. Eight existing
keepalive/task/destination/NE success and failure totals use checked additions
under the existing client mutex; Stats returns one coherent tuple. Report methods
record one final helper result after internal retries, not each HTTP attempt.
Direct keepalive calls remain outside the existing loop-result recording
boundary. Start/Stop, HTTP reconnect and learned identifiers preserve the epoch;
a new client gets a fresh one. Existing stop logging adds qualification without
changing LastKeepalive, LastError, IsConnected, cancellation, stopped state or
retry scheduling. Nil/literal observations remain unqualified.

X1 server revision and limiter-cache diagnostics instead have independent
NewServer owners. A short revision barrier covers five checked classifications
and metadata, then releases before logs/errors. Cache TTL/capacity eviction
recording uses the existing limiter mutex and checked arithmetic. The new
RateLimiterDiagnostics getter returns the same eviction total and exact current
Entries gauge with metadata; legacy RateLimiterStats keeps its tuple API without
a second sample. Getters never expire entries or create epochs. Start/Shutdown,
cache churn and listener failure preserve both owners; replacing a server changes
them. Revision admission/errors, limiter tokens, configured capacity/TTL, exact
entry count and bounded warning deduplication remain unchanged. NewServer has no
fallible constructor return; later Start failure cannot manufacture a new owner.
No private manager/X1 management-wire family is added.

Implementation and regression evidence:

- [x] [Single-snapshot native source mapping](../../internal/pkg/processor/processor_li.go), [existing checked source attribution boundaries](../../internal/pkg/processor/source/rtp_attribution_counters_test.go), and [actual finite RTP capture to direct status/wire and virtual-hunter alias, typed maximum/availability and single-read controls](../../internal/pkg/processor/processor_li_source_counters_test.go).
- [x] [Manager processing snapshot](../../internal/pkg/li/manager_processing_counters.go), [existing generic/activation boundaries and stop log](../../internal/pkg/li/manager.go), [RADIUS admission boundaries](../../internal/pkg/li/radius_admission.go), [actual five-population recording, multi-task units, valid admission, coherent lifetime/log/concurrency controls](../../internal/pkg/li/manager_processing_counters_test.go), and [non-LI neutral availability](../../internal/pkg/li/manager_processing_counters_stub_test.go).
- [x] [Existing X1 client report/keepalive boundaries](../../internal/pkg/li/x1/client.go), [checked client arithmetic](../../internal/pkg/li/x1/client_counters.go), and [eight actual outcome, final retry/ACK/health, lifetime, log and concurrent-snapshot controls](../../internal/pkg/li/x1/client_counters_test.go).
- [x] [X1 server checked revision/cache recording and passive independent getters](../../internal/pkg/li/x1/server.go), [actual classification/eviction, valid admission, exact gauges, lifetime and concurrent-snapshot controls](../../internal/pkg/li/x1/server_diagnostic_counters_test.go), and [existing revision response expectations](../../internal/pkg/li/x1/revision_test.go).
- [x] [Detached source JSON with future/unknown metadata and shared overflow](../../internal/pkg/statusclient/li_source_counters_test.go), and [older-reader exact field-19 compatibility retaining all previous LI owners and per-hunter observations](../../internal/pkg/processorcount/li_source_counters_compatibility_test.go).

Near-maximum fixtures seed diagnostic values before actual recording; they do not
generate 2^64 operations. Client tests exercise real report/retry/acknowledgment
logic with a fake RoundTripper, not a new TLS receiver. Keepalive cases explicitly
record the existing loop-result boundary. Manager lookup-error testing models an
existing filter reference whose registry task is absent rather than scheduling a
deactivation race. Server tests exercise protocol/cache APIs, not authenticated
task delivery. Native source coverage uses a real finite PCAP RTP record and
normal source batching/lifecycle completion into direct status mapping and a
protobuf roundtrip, not a management RPC. Its explicit shared-source overflow
control does not claim that attribution itself overflowed. Independent source,
authority and projection reviews found no material issues.

Broader cumulative-counter and stage-accounting rows remain open, including
kernel/map cell/sum overflow and separate loss-change detection. Analysis revision
stays `network-observations-v13`; no performance acceptance gate, hardware
qualification, durable format or configured resource-limit change.

Focused native source/status race checks pass three repetitions, covering an
actual finite RTP record, shared source overflow and virtual-hunter aliases.
Manager normal non-LI/LI checks pass, and LI/all+LI race checks pass three
repetitions. X1 client and server normal checks pass; their LI/all+LI race checks
also pass three repetitions.
Consumer source qualification, detached JSON and old-reader compatibility pass
ordinary and all+LI race checks three times. Independent source, authority and
projection reviews found no material issues. Management generation reproduces
exactly.

Full affected all+LI race suites pass every LI package, delivery (112.294s),
processor (204.989s) and affected processor subpackages. Full consumer race
suites pass. Supported non-CUDA build partitions, vet and LI implementation
exclusion pass. Manual checks and every English, German and Catalan edition
pass with all 6,683 current messages translated; the existing gettext/mdBook
version warning remains nonfatal. Production/test hashes remain frozen. Final
serialized project verification is recorded below when complete.

The final serialized `make test` passes all-tag packages, integration (124.592s)
and every dedicated LI package. Final frozen source/test hashes remain unchanged
through project verification. All three scoped native-source/private manager/X1
items are complete: the plan now contains 335 checked and 97 unchecked items.
Broader cumulative-counter and stage-accounting rows remain open. These checks
make no physical capture, privileged kernel, CUDA, new authenticated management
RPC or MDF receiver-acceptance claim.


<a id="hc-22-send-error-products"></a>

## Best-effort send-error packet products

The optional `send_error_packet_products` field identifies products passed to an actual whole-message best-effort RPC `Send` that returned an error. It includes cancellation after the call begins and counts only surviving products after partial selection. A failed empty send records zero products. The result describes uncertain attempted outcomes, not unique packet loss, RPC call counts, remote receipt, acceptance or custody. Pre-send failures, unsupported peers, queue and selection refusals, retirement and reliable sinks are excluded.

One recording operation updates the stage and its existing legacy dropped aggregate under the shared collector snapshot barrier. Both use checked additions, the existing source epoch and sticky saturation marker. Exact maximum remains distinguishable from overflow. This nonadditive subset must not be summed into legacy dropped totals again. Transport replacement retains the source owner. Sealed batch stats remain immutable; later heartbeat and newly sealed batch snapshots observe the increment. Native sources and legacy collectors lack this RPC stage and report it unavailable.

The optional field is additive data field 23 and management field 55. Neutral batch conversions retain value and presence. Receiver heartbeat storage, detached status/topology responses, JSON and remote Nodes/Statistics retain absent versus measured-zero values and source metadata. Received-batch reports retain their independent receiver/source scope and do not overwrite heartbeat observations. Reporting and display introduce no fleet loss sum, rate, health decision, admission or flow-control change.

The same receiver path previously omitted the existing selection-revalidation field from storage and status/topology reconstruction. This increment repairs that omission, including detached pointer storage, legacy clearing and registration replacement. Tests now exercise the actual management RPC path instead of relying solely on typed projections.

Implementation and regression evidence:

- [x] [Paired source recording](../../internal/pkg/hunter/stats/collector.go), [coherent checked snapshots](../../internal/pkg/hunter/stats/counters.go), and [zero, maximum, overflow, lifetime and concurrent-snapshot controls](../../internal/pkg/hunter/stats/send_error_test.go).
- [x] [Actual failed-send boundary](../../internal/pkg/hunter/forwarding/manager.go) and [success, partial selection, pre-send exclusions, blocked-send cancellation, retirement separation, legacy capability and immutable snapshot controls](../../internal/pkg/hunter/forwarding/send_error_test.go).
- [x] [Neutral adapter roundtrips](../../internal/pkg/pipeline/grpcadapter/send_error_test.go), [source conversion](../../internal/pkg/processor/source/send_error_conversion_test.go), [known-field report snapshots](../../internal/pkg/batchreport/send_error_test.go), [receiver storage](../../internal/pkg/processor/hunter/send_error_stats_test.go), and [selection storage correction](../../internal/pkg/processor/hunter/selection_revalidation_storage_test.go).
- [x] [Actual heartbeat RPC to status/topology and JSON, with native unavailability controls](../../internal/pkg/processor/send_error_telemetry_test.go), and [direct, relay and reliable mTLS report separation from heartbeat observations](../../internal/pkg/processor/packet_batch_reports_integration_test.go).
- [x] [Detached CLI JSON](../../internal/pkg/statusclient/send_errors_test.go), [remote conversion](../../internal/pkg/remotecapture/send_errors_test.go), [all three manual topology paths and actual TUI handler/model replacement](../../internal/pkg/tui/send_errors_test.go), and [bounded Nodes/Statistics/report rendering](../../internal/pkg/tui/components/send_errors_test.go).
- [x] [Exact older-reader heartbeat/status/topology roundtrips](../../internal/pkg/processorcount/send_error_compatibility_test.go), and [retained protobuf payload, canonical signed-wire digest and cryptographic receipt validation](../../internal/pkg/packetreceipt/send_error_compatibility_test.go).

Producer transport fixtures use fake streams to qualify the actual `Send` boundary; they do not prove receiver acceptance or unique final loss. Near-maximum tests seed values before recording rather than generating 2^64 operations. Typed maximum publication checks are separate from actual collector recording. The native case constructs a LocalSource and virtual-hunter projection, including a shared-source overflow control, without claiming physical capture. The existing direct/relay/reliable test uses actual mTLS RPCs to preserve independent measured-zero heartbeat stages and historical batch stages. Older-reader descriptors remove exactly fields 23 and 55 while retaining preceding fields, then preserve deterministic whole-message bytes through unknown backing.

Reliable custody digests include the full protobuf batch, including its historical stats. Retention tests preserve the original payload and unknown new field through an older reader, validate real signatures and reject changed counts or absent/zero substitutions. This qualifies canonical payload and cryptographic validators, without claiming new disk crash recovery or a new RPC receipt exchange. Report whitelist copying is independent of signed custody. No retained signed batch is retrofitted with newer stats, and no durable format changes.

Independent producer, receiver, consumer, authority and compatibility reviews found no material issues. Broader stage-accounting and cumulative-counter requirements remain open, including kernel/map overflow and separate loss-change detection. Analysis revision stays `network-observations-v13`; no performance acceptance gate, hardware qualification or configured resource-limit change.

Focused producer, propagation, consumer and management compatibility race checks pass three repetitions in their applicable all, hunter, standalone TUI and all+LI partitions. Signed-custody compatibility checks also pass three race repetitions. Both data and management generation reproduce exactly.

Full affected all+LI race suites pass hunter (45.776s), processor (184.631s), their subpackages, neutral pipeline, batch reports, receipt validators and every LI package, including delivery (118.313s). Full consumer race suites pass types, remote conversion, JSON, TUI (160.831s), components (116.681s) and management compatibility. Supported non-CUDA build partitions, vet and LI implementation exclusion pass. Manual checks pass all 47 checks with all 6,686 current messages translated, and English, German and Catalan editions build and render the new passages. The existing gettext/mdBook version warning remains nonfatal. Source/test hashes remain frozen. These checks make no physical capture, privileged kernel, CUDA or receiver-acceptance claim for failed sends.

The final serialized `make test` passes all-tag packages, integration (127.973s) and every dedicated LI package. Frozen source/test hashes remain unchanged through project verification. The scoped send-error item is complete: the plan now contains 336 checked and 97 unchecked items. Broader cumulative-counter, generic-drop and stage-accounting rows remain open.


<a id="hc-22-observed-capture-refusals"></a>

## Observed-capture refusal attempts

The pre-callback lifetime/policy gate now exposes `observed_capture_boundary_refused_attempts`. It counts refused calls, including repeated retained-work validity probes, rather than packet products, original captures or unique final losses. A completed SIP callback may span multiple retained segments; its gate does not expose that cardinality. Only the existing gate-refusal branch records one attempt. Initialization errors and admitted callbacks returning false are excluded, as are refusals at other entry points and later selection, queue, send or retirement boundaries.

Paired recording updates the new attempt stage and existing legacy dropped aggregate under one source snapshot barrier. Checked additions preserve exact maximum versus sticky overflow, sharing the existing source epoch and saturation marker. Another source counter may set that marker. This is a nonadditive subset of legacy mixed dropped/channel totals, not an additional packet loss. Forwarding-manager replacement retains the collector lifetime. Sealed batches keep their historical snapshots; later source snapshots observe later refusals. Optional capability publication retains unavailable presence for legacy collectors. Native tap has no equivalent callback gateway and remains unavailable for this exact stage.

Data field 24 and management field 56 carry the additive optional counter. Neutral batching, both adapters, source conversion, receiver storage, detached status/topology responses and known-field last-batch reports preserve availability and units. Heartbeat observations and received-batch report ownership stay independent. JSON and remote Nodes/Statistics display per-source and per-receiver diagnostics without changing fleet totals, rates, readiness, admission or flow control.

Implementation and regression evidence:

- [x] [Source recording](../../internal/pkg/hunter/stats/collector.go), [coherent checked snapshot](../../internal/pkg/hunter/stats/counters.go), and [actual recording, maximum/overflow, lifetime and paired-snapshot regressions](../../internal/pkg/hunter/stats/observed_boundary_test.go).
- [x] [Pre-callback boundary and capability-gated sealing](../../internal/pkg/hunter/forwarding/manager.go), [closed, wrong-generation, expired-policy, admitted-false, initialization, legacy and replacement controls](../../internal/pkg/hunter/forwarding/observed_boundary_test.go), and [actual SIP-handler delegation to the forwarding gate](../../internal/pkg/voip/observed_boundary_counters_hunter_test.go).
- [x] [Neutral adapter roundtrips](../../internal/pkg/pipeline/grpcadapter/observed_refusal_test.go), [source conversion](../../internal/pkg/processor/source/observed_refusal_conversion_test.go), [known-field report snapshots](../../internal/pkg/batchreport/observed_refusal_test.go), and [receiver presence, clearing, ownership and detached storage](../../internal/pkg/processor/hunter/observed_refusal_stats_test.go).
- [x] [Actual heartbeat RPC through status/topology and JSON, plus native-unavailable projections](../../internal/pkg/processor/observed_capture_refusals_telemetry_test.go), and [actual direct/relay/reliable mTLS reports remaining distinct from measured-zero heartbeat stages](../../internal/pkg/processor/packet_batch_reports_integration_test.go).
- [x] [Remote conversion](../../internal/pkg/remotecapture/observed_capture_refusals_test.go), [detached JSON](../../internal/pkg/statusclient/observed_capture_refusals_test.go), [manual topology paths and TUI handler/model replacement](../../internal/pkg/tui/observed_capture_refusals_test.go), and [bounded Nodes/Statistics/report rendering](../../internal/pkg/tui/components/observed_capture_refusals_test.go).
- [x] [Exact older-reader whole-message compatibility retaining previous fields](../../internal/pkg/processorcount/observed_capture_refusals_compatibility_test.go), and [historical signed-payload preservation and cryptographic receipt validation](../../internal/pkg/packetreceipt/observed_refusal_compatibility_test.go).

Near-maximum tests seed diagnostic values before actual recording, rather than producing 2^64 refusals. SIP coverage delegates real handler calls through the actual forwarding manager for differently sized inputs, then checks that an admitted empty-call callback returning false adds no refusal. It does not claim a new TCP reassembly integration test. Typed maximum management publication is separate from actual source recording. Native coverage constructs a LocalSource/virtual-hunter projection and shared overflow control without physical capture. The mTLS fixture transmits distinct batch, heartbeat and retained reliable observations; it does not interpret diagnostic attempts as acceptance or loss.

Older-reader fixtures remove exactly data field 24 and management field 56 while retaining earlier stages, preserving deterministic complete heartbeat/status/topology bytes and independent source epochs. Signed-payload fixtures preserve historical protobuf bytes and unknown new fields, validate real signatures, and reject changed counts or absent/zero substitution. They qualify canonical payload and cryptographic validators, not a new disk crash-recovery or RPC receipt-exchange scenario. New snapshots never retrofit retained signed batches.

Broader stage-accounting and cumulative-counter requirements remain open. Analysis revision stays `network-observations-v13`; no performance gate, hardware qualification, retained format or configured resource-limit change.

Focused producer and actual SIP-caller normal checks pass; all-tag and hunter-tag race checks pass three repetitions. Propagation, receiver and signed-payload compatibility checks pass ordinary and all+LI race checks three times. Consumer normal checks and all/standalone-TUI race checks pass three repetitions, retaining the previous send-error and bounded Nodes presentation regressions. Actual management/packet mTLS RPC and exact older-reader management compatibility checks also pass three race repetitions. Independent producer, propagation, consumer, authority and root-test reviews found no material issues. Both data and management generation reproduce exactly. Manual checks pass with all 6,689 current messages translated, and English, German and Catalan editions build; the existing gettext/mdBook version warning remains nonfatal.

Full affected all+LI race suites pass hunter (45.968s), processor (184.115s), VoIP (21.569s), their subpackages, neutral pipeline, batch reports, receipt validators and every LI package, including delivery (118.068s). Full consumer race suites pass, including TUI (161.077s), components (120.621s) and management compatibility. Supported non-CUDA build partitions, vet and LI implementation exclusion pass. Frozen source/test hashes remain unchanged. These checks make no physical capture, privileged kernel, CUDA or unique packet-loss claim.

The final serialized `make test` passes all-tag packages, integration (130.922s) and every dedicated LI package. Frozen source/test hashes remain unchanged through project verification. The scoped observed-capture refusal item is complete: the plan now contains 337 checked and 97 unchecked items. Broader generic-drop, stage-accounting and cumulative-counter rows remain open.


<a id="hc-22-kernel-overflow-continuity"></a>

## Kernel overflow and evidence-loss continuity

The per-domain/per-CPU decision map now stores 16-byte `{value, overflow}` cells. The C helper and injected classic-predicate reason-12 rejection both cap values at `MaxUint64`; reaching the maximum remains exact and a subsequent increment sets a sticky marker. Checked per-reason CPU sums and cross-domain reason-11 evidence-loss sums cannot wrap. The backend assigns its epoch only after successful map, port-policy and CPU-layout initialization. All domains share that map owner, while decision-family and aggregate evidence-loss overflow stay separate. Controller generations and source, reader and clock counters retain their own lifetimes.

A final concurrency review identified a same-CPU preemption hazard in plain per-CPU load/store updates. The loader now probes actual 64-bit compare-and-exchange support in a socket filter and patches the shared linked helper with bounded atomic updates. The translated rejection calls the same helper. Retry exhaustion persistently marks diagnostic uncertainty, independently of numeric overflow; subsequent reads remain unavailable and correlation maintenance fences continuity until backend replacement. This changes diagnostic qualification, without authorizing packets or weakening policy. The generated legacy object has no modern atomic opcodes. Fallback requires an identified Linux 5.8–5.11 release and a recognized unsupported-atomic verifier error; permission, resource, unknown or newer-kernel failures propagate. The compatibility rationale follows the historical [BH serialization](https://kernel.googlesource.com/pub/scm/linux/kernel/git/rt/linux-rt-devel/+/refs/heads/linux-5.10.y-rt-patches/patches/0018-softirq-Make-softirq-control-and-processing-RT-aware.patch) and the later [atomic instruction introduction](https://github.com/torvalds/linux/commit/5ffa25502b5a). A release string does not certify arbitrary vendor changes.

Backend reads validate the fixed PossibleCPU shape and cell representation, return detached raw reason-11 vectors and leave failed reads unqualified. The maintenance path keeps those raw vectors separately from published capped totals. It detects CPU/domain changes even when their aggregate is unchanged, invalidates before correlation settlement and retains uncertainty through failed-read/layout gaps. Recovery fences pending claims once before continuity resumes. Same-epoch layout changes cannot grow the retained baseline; a new map epoch can establish a new fixed layout after invalidation. A raw-cell overflow invalidates every subsequent pass until backend replacement. An unchanged capped sum without cell overflow still permits correlation continuity, while later raw losses remain observable. Status sampling never advances this private baseline.

Per-scope `kernel_counters` (field 26) qualifies decision observations; `kernel_loss_counters` (field 49) qualifies only `evidence_kernel_lost`. The aggregate requires complete, consistent map-owner/layout samples. Failed or mixed samples retain incomplete legacy observations without borrowing reader metadata. Optional/versioned metadata distinguishes unavailable from measured zero and exact maximum from lower bounds. Existing whole-message heartbeat/native/status/topology cloning preserves the new owners and future protobuf backing. JSON retains metadata availability, and Nodes displays each diagnostic separately. Overlapping reasons never form unique packet loss, fleet loss rates, freshness, health, custody or control decisions.

Implementation and regression evidence:

- [x] [C counter cell and helper](../../internal/pkg/capture/ebpfadmission/bpf/admission.c), [translated rejection arithmetic](../../internal/pkg/capture/ebpfadmission/translate.go), [validated backend snapshots and checked reduction](../../internal/pkg/capture/ebpfadmission/backend_linux.go), and [neutral private raw-snapshot contract](../../internal/pkg/mediaadmission/kernel_counters.go).
- [x] [Actual atomic capability probe, strict legacy selection, helper replacement and forced-contention uncertainty tests](../../internal/pkg/capture/ebpfadmission/counter_atomic_linux_test.go), plus [both-endian object/BTF/translator-layout tests, pure arithmetic, actual C and translator maximum/overflow execution, backend lifetime/detachment and actual full-ring loss after a capped total](../../internal/pkg/capture/ebpfadmission/kernel_counters_test.go), with [little-endian](../../internal/pkg/capture/ebpfadmission/admission_bpfel.go) and [big-endian](../../internal/pkg/capture/ebpfadmission/admission_bpfeb.go) generated bindings and their checked-in objects.
- [x] [Passive status and raw maintenance baseline](../../internal/pkg/capture/admissionintegration/status.go), [real backend activation wiring](../../internal/pkg/capture/admissionintegration/status_linux.go), and [actual correlator pending-claim settlement, capped-sum continuity, CPU/domain compensation, persistent overflow, errors/recovery/layout/epoch, metadata separation and concurrency regressions](../../internal/pkg/capture/admissionintegration/kernel_counters_test.go).
- [x] [Transport mapping and independent owner controls](../../internal/pkg/admissiontelemetry/kernel_counters_test.go), [actual mTLS collector heartbeat to status/topology and detached JSON, plus native projection](../../internal/pkg/processor/admission_kernel_counters_test.go), [detached JSON with future backing](../../internal/pkg/statusclient/admission_kernel_counters_test.go), and [bounded Nodes rendering and availability](../../internal/pkg/tui/components/admission_kernel_counters_test.go).
- [x] [Exact old-reader complete-message compatibility](../../internal/pkg/processorcount/admission_kernel_compatibility_test.go), removing exactly fields 49 and 26 while retaining preceding clock/controller metadata, source independence and nested future backing.

The established privileged command suite also exposed live scoped Call-IDs reaching per-call PCAP filenames without display projection. The startup path now installs the existing projection for native live-isolated sources as well as finite replay. Internal source/dialog keys, authorization, completion and collision handling retain their existing scope. An [actual startup regression](../../internal/pkg/processor/live_output_scope_test.go) reproduces `ENAMETOOLONG` before the fix and verifies distinct files for two physical source scopes sharing one display Call-ID, original callback metadata, exact packet bytes and capture times. Independent-selector command fixtures now explicitly omit the separate local SIP restriction; new controls retain that restriction and require unassociated media refusal under managed IP and empty-policy alternatives. These controls preserve the existing conjunctive local policy rather than changing packet authorization to satisfy an obsolete fixture.

Boundary fixtures seed near-maximum values rather than execute 2^64 operations. Retry-exhaustion scheduling uses an instruction interpreter; byte-level atomic encoding checks in both byte orders and actual kernel compare/overflow execution independently qualify emitted instructions. The installed assembler requires explicit atomic immediates to prevent unintended legacy XADD encoding. Historical compatibility is source/ISA evidence plus legacy-mode execution on the current kernel, rather than an actual Linux 5.8–5.11 kernel run. The isolated privileged suite executes native kernel C and translated BPF paths, actual ring-buffer reservation failure and a subsequent loss with unchanged capped aggregate. Existing isolated policy, offline libpcap predicate-equivalence and shadow-correlation tests also run. Both endian objects are parsed and their BTF layouts checked, while actual kernel execution uses the native byte order. Linux s390x and Darwin arm64 CGO-disabled builds qualify production cross-build selection, not nonnative kernel execution. Generation uses the existing recorded compiler/container toolchain for reproducible objects, without a dependency or toolchain upgrade.

Maintenance tests use bounded raw-reader fixtures with real controller and correlator APIs, asserting classification only after pending settlement. Typed maximum publication fixtures are independent from actual kernel arithmetic. The real mTLS management test exercises collector, heartbeat, receiver storage, status/topology and JSON; its native case is a constructed local-source projection, not physical capture. Older-reader tests preserve complete deterministic protobuf bytes. No maps are pinned or migrated in place: new backends create volatile maps matching the regenerated layout. No durable format or signature input changes.

Focused maintenance, consumer and scoped-output race checks pass three repetitions in ordinary and LI builds. Actual management RPC publication and exact older-reader compatibility checks pass three race repetitions. After the atomic wire correction, the ordinary kernel race suite and isolated privileged full kernel race suite both pass three repetitions; the privileged run executes all cases with no skips (12.809s). Both-endian generation reproduces exactly and final Linux s390x/Darwin arm64 CGO-disabled cross-builds pass. Full affected all+LI race suites pass, including hunter (39.851s), processor (160.132s), their subpackages and all LI packages; unchanged portions reuse passing cache entries. Full consumer race suites also pass on the unchanged consumer revision. Supported non-CUDA build partitions, vet and LI implementation exclusion pass. Independent atomic, ABI, lifetime, maintenance, publication and output reviews found no remaining material issue. Manual checks pass with all 6,693 current messages translated, and all three editions build and render the new passages; the existing gettext/mdBook version warning remains nonfatal.

The final established `make test-ebpf` passes kernel, live libpcap integration and every tap/hunter command group (CLI suite 573.967s). Independent managed selectors pass all six topology/mode cases; mandatory local selection passes enforce, shadow and disabled modes, including actual matching-call media output and joined-output refusal controls. Its positive media uses ports within the existing classic capture range. The optional measurement remains intentionally skipped with measurement disabled; no new performance gate is introduced.

The final serialized `make test` passes all-tag packages, integration and every dedicated LI package. Supported role builds, vet and LI exclusion also pass after the final fixture correction. Frozen production/test/artifact hashes remain unchanged through verification. The scoped kernel item is complete: the plan now contains 338 checked and 97 unchecked items.

Broader cumulative-counter and stage-accounting requirements remain open. This work adds no performance gate, hardware/NIC-offload qualification or configured resource-limit change. Analysis revision stays `network-observations-v13`.


<a id="hc-1-effective-reconstruction"></a>

## Effective reconstruction and SIP scheduling configuration

`show config --effective --source live|offline` now reports the five existing SIP scheduling controls and eleven IPv4/IPv6 reconstruction controls. Its version-1 fixed resource allowlist grows from 13 to 29 entries. Startup and diagnostics share the SIP resolver; existing fragment resolver APIs delegate to the same value path with optional provenance. No source priority, strict parser, defaults, runtime limits, flags, queues, authority, wire or storage format changes.

Duration rows show the selected semantic Go duration and exact effective nanoseconds. Port rows preserve selected decimal strings, including order and duplicate spelling, and report the deduplicated effective ports; disabled port hints make their effective port list inactive. Explicit empty lists remain distinct from omission. IPv4 aggregate limits belong to each reassembler, IPv6 aggregate limits to the shared pool, and per-datagram limits retain separate scopes. Scheduling and reconstruction settings apply to live and ordered-file capture. The result projects configured resources, without claiming actual backend allocation or discovered protocol/filter applicability. Flag and canonical environment selections have explicit provenance; the existing `viper` label retains uncertainty among programmatic, file and Viper-default selections. Source labels never come from comparing a value to its default.

Implementation and regression evidence:

- [x] [Shared SIP runtime resolution](../../internal/pkg/hunterconfig/sip_priority.go), [hunter delegation](../../cmd/hunt/sip_priority_config.go), [resource candidate](../../internal/pkg/hunterconfig/resources.go), and [actual checked hunter builder equivalence and detached runtime ports](../../cmd/hunt/reconstruction_report_test.go).
- [x] [Provenance-returning string/list resolution](../../internal/pkg/cmdutil/string_setting.go), [native value/source, precedence and ownership controls](../../internal/pkg/cmdutil/string_source_test.go), and [fragment APIs preserving their runtime value path](../../internal/pkg/capture/defrag_config.go).
- [x] [Fixed resource projection](../../internal/pkg/hunterconfig/report.go), [defaults, owner scopes, nanosecond values, requested versus effective ports, inactive/empty semantics, strict runtime equivalence, secret exclusion and nonmutation controls](../../internal/pkg/hunterconfig/reconstruction_report_test.go), and [command JSON/status validation](../../cmd/show/reconstruction_config_test.go).

The integrated race suite exposed an ambiguous lifecycle error after a sender acquired the enqueue gate but before it reserved forwarding payload. [Blocking forwarding admission](../../internal/pkg/capture/packet_buffer_forwarding_payload.go) now maps generic shared-budget closure to an actual stopped-buffer cause only when that cause exists. Caller cancellation retains priority over buffer cancellation and input closure; an independently closed shared pool retains its own error. [Deterministic reservation barriers](../../internal/pkg/capture/packet_buffer_forwarding_payload_test.go) cover nil/shared pools, all three stop causes, joined senders, unchanged retained charges, no extra enqueue/drop/demotion, and exact final refunds. The [input-byte wait regression](../../internal/pkg/capture/packet_buffer_payload_test.go) still requires the specific input-closure cause.

Isolated focused ordinary and hunter/CLI race checks pass three repetitions, including actual checked-builder equivalence. Both ordinary and all+LI capture admission race checks pass three repetitions after the lifecycle correction. Independent resolver/provenance/scope and admission-ownership reviews found no material issue. The full affected all+LI race suites pass, as do supported non-CUDA role builds, vet and LI implementation exclusion. Actual CLI smoke checks for both live and offline JSON verify all 29 entries, version/source, nanosecond precision, requested port spelling versus deduplicated effective ports, owner scopes and secret exclusion. These diagnostics do not start capture.

Manual checks pass all 47 checks with all 6,695 current messages translated, and English, German and Catalan editions build. The final serialized `make test` passes all-tag packages, integration (118.592s) and every dedicated LI package. Frozen source/test hashes remain unchanged through verification. The scoped configuration-report item is complete, bringing plan accounting to 339 checked and 97 unchecked items. The broader all-settings/effective-configuration requirements remain open; no new performance acceptance target, privileged kernel rerun or attached-backend qualification is implied.


<a id="hc-6-forwarding-callback-ownership"></a>

## Joined forwarding callbacks and shutdown cleanup errors

Forwarding callback launch and retirement now share a mutex-protected ownership boundary. Both an immediate disconnect and a pending disconnect delivered to a later callback setter reserve a wait-group claim before launching. The callback runs outside owner locks. Sender completion precedes the callback launch fence and join, because an already accepted callback may need to cancel a blocked stream send. Production connection retirement joins this expanded `Wait` before closing or replacing the forwarder. Sink-only producers have no asynchronous sender. `Close` joins callbacks only once sender completion is established; its existing sender/capture-join precondition remains, and an early direct `Close` with a live sender is not a completed retirement. A callback must not synchronously join its own owner; current production callbacks cancel a generation or launch a separately tracked retry worker.

Implementation and regression evidence:

- [x] [Launch reservation, retirement fence, sender completion and callback joins](../../internal/pkg/hunter/forwarding/manager.go), with [blocked notifications, late setter/refusal, concurrent exactly-once notification and an actual blocked stream released by its callback](../../internal/pkg/hunter/forwarding/disconnect_callback_lifecycle_test.go).
- [x] [Production connection cleanup](../../internal/pkg/hunter/connection/manager.go) and [packet-pass replacement](../../internal/pkg/hunter/connection/packet_pass.go) retain sender/callback joins before resource release and existing generation checks. These call paths are unchanged.
- [x] [CLI final-close error preservation](../../cmd/hunt/runtime.go), with [actual native cleanup retry failures alongside successful or failed run results](../../cmd/hunt/runtime_test.go). Both cleanup causes remain discoverable, together with the original run failure; the final retry is no longer log-only.

Focused ordinary and all+LI forwarding and existing connection-ownership race checks pass three repetitions. The CLI lifecycle race regressions pass three repetitions. Independent callback ordering and CLI defer/error reviews found no material issue. Operator failure documentation is updated in English, German and Catalan. The full affected all+LI race suites pass, including hunter (53.129s) and forwarding (7.962s). Supported non-CUDA role builds, vet and LI implementation exclusion pass. The final serialized `make test` passes all-tag packages, integration (125.014s) and every dedicated LI package. Manual checks pass all 47 checks with all 6,696 current messages translated; English, German and Catalan editions build and render the new guidance. The existing gettext/mdBook version warning remains nonfatal. Frozen source/test hashes remain unchanged through verification. No privileged capture or new delivery guarantee is claimed.

The broad first-stop deadline coordinator, accepted-work draining, typed shutdown outcomes and uncooperative-owner handling remain open. This increment changes neither authorization/expiry, custody, generation identity nor configured resource limits, and adds no performance gate. Existing broad checklist rows remain unchecked; accounting stays at 339 checked and 97 unchecked.


<a id="hc-6-terminal-capture-admission"></a>

## Terminal capture admission fence

Capture now has a permanent stop-admission boundary distinct from transient input cancellation. Its immutable atomic state owns the stopped bit, capture epoch and active publication permits. Stopping preserves the epoch and queued originals, refuses new epoch/source publication and cancels the currently published setup without taking lifecycle or result locks. Cancellation-handle publication stores then rechecks the gate, covering both concurrent setup orders. `RequestStop` and `Quiesce` remain transient and can still precede an authorized restart.

Irreversible policy publication admits a callback before invoking it. A callback that wins admission before stop may finish its existing work, including initiating stop itself; its subsequent source reopen is refused. Stop neither waits for that callback nor grants authority. The run owner still joins it. Live compiler/activation/readiness paths, initial and replacement policy, processor exclusions, queue preparation and offline rearm enforce the terminal boundary. Offline epoch admission precedes completion-owner publication, avoiding an unlaunched completion channel that cleanup could wait on forever. Next-pass refusal preserves the old queue and closes only a newly prepared replacement. Existing valid unscoped callbacks remain intact.

Hunter faults and setup exits fence before local cancellation, and shutdown paths fence before joining workers. A dedicated cancellation-only stop refusal remains benign even before run cancellation becomes visible; a joined actual storage or owner error remains fatal. Accepted native, consumer and delivery lifetimes still follow the existing immediate run cancellation. This is a source-admission prerequisite, not the graceful-drain or deadline coordinator. A future coordinator must separate source setup refusal from processing authenticated revocation/destination blocks and current expiry while accepted owners remain live.

Implementation and regression evidence:

- [x] [Atomic stop, epoch and publication permits](../../internal/pkg/hunter/capture/stop_admission.go), [live setup, policy, queue and readiness checks](../../internal/pkg/hunter/capture/manager.go), and [offline rearm ownership](../../internal/pkg/hunter/capture/offline_pass.go).
- [x] [Deterministic blocked setup, cancellation publication, policy permit orders, callback-triggered stop, actual file-backed captured-original/epoch preservation, stale epoch refusal, delayed replay rearm and transient recovery](../../internal/pkg/hunter/capture/stop_admission_test.go).
- [x] [Hunter first-fault/setup cancellation handling](../../internal/pkg/hunter/health.go), [pre-join shutdown fences](../../internal/pkg/hunter/hunter.go), [cancellation versus joined real-error controls](../../internal/pkg/hunter/stop_admission_test.go), and [actual capture-owner/store-retention regression](../../internal/pkg/hunter/lifecycle_test.go).

The store-retention fixture now raises its first fault after an actual admission attachment exists. Its former discovery-provider fault correctly cannot create a new backend owner after terminal fencing. The retained-owner assertion, failed early close and exclusive store reopening checks remain. Internal compiler/device fixtures seed their epoch through the new private publication path; no public diagnostic setter is added.

Focused normal, hunter race and all+LI race checks pass, with three repetitions for both race partitions. Independent source, callback compatibility, ownership and authorization-scope reviews found no remaining material issue. Full affected all+LI race suites pass, including hunter (41.320s), with passing cache entries reused for unchanged packages. Supported non-CUDA role builds, vet and LI implementation exclusion pass. The final `make test` passes all-tag packages and every dedicated LI package; unchanged integration results are reused from the preceding passing run. Manual checks pass all 47 checks with all 6,697 current messages translated, and English, German and Catalan editions build and render the new guidance. The existing gettext/mdBook version warning remains nonfatal. Runtime/test logic remains unchanged through qualification.

The established `make test-ebpf` also passes actual kernel/live-capture checks and every tap/hunter command group (574.259s), including domain isolation, negotiation/capacity/reconnection recovery, partial SDP, reliable provisional answers, independent selectors and mandatory local selection. Only its explicitly disabled optional measurement is skipped. No new performance gate or deadline-coordinator qualification is implied. The [established isolated runner](../../test/scripts/test_voip_ebpf.sh) executes these cases in a disposable privileged container.

No setting, durable/wire format, policy lease, capture generation, destination authority or configured resource limit changes. The full shutdown coordinator, accepted-work draining and configured deadline outcomes remain open. Broad checklist accounting stays at 339 checked and 97 unchecked; no performance target is introduced.


<a id="hc-6-bounded-shutdown"></a>

## Bounded running-hunter shutdown

A running hunter now separates a stop request from accepted native/analysis/output
work. The first observed stop fixes monotonic drain and total deadlines; repeated
requests cannot extend them. Defaults are 5,000 and 10,000 milliseconds, with
positive explicit values and drain no greater than total. Flags, canonical
environment, YAML and typed configuration share validation and effective reporting;
the version-1 resource projection now contains 31 entries.

Source admission and capture queue inputs are fenced immediately. Connection
setup, retry and replacement stop while the accepted payload/control generation
keeps its existing identity. Native protocol successors cannot be constructed
after stop. Authenticated changes that cannot be applied safely during drain
fail closed; late grants cannot enable blocked destinations, and recovered event
custody cannot rotate into a fresh session. Existing signed rejection and expiry
checks remain active.

Best-effort completion uses the sole sender's memory/disk settlement barrier after
native production and final sealing have joined. It is local handoff settlement,
not receiver custody. Reliable raw completion uses verified receipt frontiers;
event completion waits for acknowledgements of its sealed producer target.
Direct clock checks immediately before raw/event send admission prevent a delayed
cancellation observer from extending delivery. Started sends and contextless
storage operations retain their owners until actual completion.

Drain expiry stops remote waiting and cancels transport without retiring pending
durable records. The caller can receive a total-deadline result while cleanup is
still blocked. `RunDone` signals the later actual completion; `Close` refuses
active ownership, and stores remain exclusively locked. Final command cleanup,
native cleanup and resource-release retries belong to the same actual run. Later
closes share the final resource result without another blocking retry. Errors
preserve original causes and distinguish incomplete delivery, cleanup failure and
deadline expiry; success can finish early.

Implementation and regression evidence:

- [x] [Strict limits and configuration](../../internal/pkg/huntershutdown/config.go), [shared resolution](../../internal/pkg/hunterconfig/shutdown.go), [CLI precedence/preflight](../../cmd/hunt/shutdown_config_test.go) and [typed preflight](../../internal/pkg/hunter/shutdown_config_test.go).
- [x] [Absolute coordinator](../../internal/pkg/huntershutdown/coordinator.go), [controlled-clock boundaries](../../internal/pkg/huntershutdown/coordinator_test.go), [run ownership](../../internal/pkg/hunter/shutdown.go), [actual blocked capture/store retention](../../internal/pkg/hunter/lifecycle_test.go) and [cleanup/deadline regressions](../../internal/pkg/hunter/shutdown_test.go).
- [x] [Queue input fence](../../internal/pkg/capture/packet_buffer_admission.go), [retained queue/owner checks](../../internal/pkg/capture/packet_buffer_fence_test.go), [connection drain fence](../../internal/pkg/hunter/connection/drain.go) and [accepted route/control and setup races](../../internal/pkg/hunter/connection/drain_test.go).
- [x] [Best-effort settlement](../../internal/pkg/hunter/forwarding/delivery.go), [memory/disk, PAUSE and blocked-send controls](../../internal/pkg/hunter/forwarding/delivery_test.go), [best-effort final admission](../../internal/pkg/hunter/forwarding/send_admission_test.go), [reliable final admission](../../internal/pkg/hunter/packetforwarding/send_admission_test.go) and [event final admission](../../internal/pkg/hunter/eventforwarding/shutdown_send_test.go).
- [x] [Event native EOF and custody](../../internal/pkg/hunter/event_drain_test.go), [dispatcher actual joins](../../internal/pkg/events/dispatcher_join_test.go), [cancellation versus sink failures](../../internal/pkg/hunter/event_join_finalization_test.go), [late policy/session races](../../internal/pkg/hunter/shutdown_policy_test.go) and [signed/mTLS late destination grants](../../internal/pkg/hunter/shutdown_access_policy_test.go).
- [x] [CLI cleanup ownership](../../cmd/hunt/runtime.go) and [actual deadline, deferred cleanup, original errors and once-only callbacks](../../cmd/hunt/runtime_test.go).

This increment bounds running-hunter stop handling. Setup before `Start`, the full
blocked-stage/protocol matrix and the broader lifecycle requirements remain open.
Normal finite EOF retains its established receipt/retirement behavior. The work
adds no wire format, processor telemetry field or performance acceptance target.

The final `make test` passes all-tag packages, including hunter and processor,
and the dedicated LI packages; unchanged integration results are reused. Supported non-CUDA role builds, test-package compilation, vet and
LI implementation exclusion pass. Manual validation passes all 47 checks with
all 6,713 current messages translated in German and Catalan; English, German and
Catalan editions build and render the changed guidance. The existing
gettext/mdBook version warning remains nonfatal.

The established kernel/live-capture command suite passed (575.524s) for the
capture and connection changes. The later dormant-spool and CLI cleanup
adjustments have dedicated regressions and full-suite coverage. The optional
measurement remains disabled; no performance gate is added. The CLI also avoids
retrying native cleanup after `RunDone`, preserving the actual owner's cached
result without another operation outside its budget.

All affected all+LI race packages pass, including the complete final hunter
rerun after its startup fixture was changed to wait for verified retained-tail
custody and actual clean source EOF. Successful grants still require clean
shutdown; deliberately retained output requires typed incomplete delivery and
exact custody preservation. Focused ownership, admission, configuration and
policy controls also pass with repeated ordinary and LI race checks. Runtime
source remains unchanged through final qualification.

<a id="hc-6-preparation-ownership"></a>

## Shared construction, preparation and shutdown ownership

Every hunter command now enters [the configured run owner](../../internal/pkg/hunter/configured_run.go) before resourceful construction, protocol setup or optional VoIP RTP admission. Pure configuration normalization precedes those callbacks. Constructor, preparation, packet processing and final cleanup use the same [first-stop coordinator](../../internal/pkg/hunter/shutdown.go); moving between stages cannot renew its drain or total budget. The legacy `Hunter.Start` entrypoint uses the same execution path. Setup observes request cancellation immediately, while successfully installed native workers retain the accepted-work lifetime until the shared drain boundary.

A deadline result can precede constructor completion or even allocation of a `Hunter`. It does not close resources under an unfinished callback. Returned partial cleanup is retained on failure, runs in reverse preparation order after actual native joins, and preserves the original error. A constructed hunter refuses `Close` while its owner is active; `RunDone` remains an actual completion signal. Native final cleanup retries finish before session retirement and cache their final resource result; the run result still preserves earlier cleanup failures. Media-rule observers retire before the admission session, including failed setup and never-started hunters. The [VoIP hooks](../../cmd/hunt/voip.go) pass the same prepared admission session to every native pass.

Implementation and regression evidence:

- [x] [Common command entrypoint](../../cmd/hunt/runtime.go), [blocked preconstruction/setup/factory, partial cleanup, retry order and retained-owner checks](../../cmd/hunt/runtime_test.go).
- [x] [Controlled-clock constructor and preconstruction tests](../../internal/pkg/hunter/configured_run_test.go) retain a real exclusive packet-store lock after the deadline, reject late setup/capture, enforce unchanged budgets and verify media-before-session cleanup.
- [x] [Native finalization](../../internal/pkg/hunter/capture_protocol_pass.go), [media-rule retirement](../../internal/pkg/hunter/media_rules.go) and [actual fake-map VoIP session transfer across two native passes](../../cmd/hunt/voip_preparation_test.go).
- [x] [Heartbeat worker retirement](../../internal/pkg/hunter/connection/heartbeat.go) now retires the lane before releasing its connection wait-group claim. The [real mutex-barrier regression](../../internal/pkg/hunter/connection/heartbeat_retirement_test.go) proves that the receiver has exited while the join still waits for lane retirement; it fails against the former ordering.

This completes the coordinator implementation across constructor, setup, run and cleanup. The broader nested-owner audit, blocked-stage/protocol integration matrix and independent delivery/correlation requirements remain open. No new wire schema, telemetry consumer or performance acceptance gate is introduced.

Final verification passes the full `make test` entrypoint (hunter 117.292s, integration 122.910s and every dedicated LI package) and complete affected all+LI race suites (hunter 126.764s, command 6.497s and connection). Repeated constructor/setup/error-preservation races pass three runs. All supported non-CUDA builds, test-package compilation, vet partitions and LI implementation exclusion pass. Manual validation passes all 47 checks with all 6,714 current messages translated in German and Catalan; three editions build, and six changed pages pass rendered review. The existing gettext/mdBook version warning remains nonfatal.

The established kernel/live-capture suite passes (575.471s), including every tap/hunter command group and mandatory local selection; only its explicitly disabled optional measurement is skipped. That run covers the new setup/session wiring before the later error-identity and final retry-result refinements, which are covered by the final full normal/race suites. Runtime/test and manual source hashes remain unchanged through their final checks. Verification uses the committed API schema.

<a id="hc-6-actual-owner-qualification"></a>

## Actual shutdown owners and outcome qualification

The runtime qualification now includes nineteen cases through default `Hunter.Start` or `RunConfigured`, with real native analysis, mTLS management and receiver paths:

- [x] [DNS/SMTP/POP3/IMAP native callbacks](../../internal/pkg/hunter/shutdown_native_integration_test.go) and [HTTP/TLS concrete constructors](../../internal/pkg/hunter/shutdown_http_tls_integration_test.go) cover twelve cases. Real installed completed-message selectors receive split captured input. Releasing the callback before drain gives clean, acknowledged output. Holding it past the total deadline preserves `ErrHunterRunning`, the exclusive store lock and an open `RunDone`; only actual callback/native cleanup permits reopening. Identity remains unchanged, reservations return to zero, and late completion cannot publish another sequence. Deadline results identify the active phase and retained responsibilities.
- [x] [Final heartbeat integration](../../internal/pkg/hunter/shutdown_heartbeat_integration_test.go) covers reliable packets and reliable/memory-only events, each with early ACK and exact drain expiry. Real signed packet receipts or verified event completion settle output before the held heartbeat. Repeated stops retain the first deadline. Native/control joins precede held preparation cleanup; store locks, receiver RPC retirement, unchanged frontiers/session policy and safe reopening are verified independently of final ACK release.
- [x] [Actual HTTP/2 blocked send](../../internal/pkg/hunter/shutdown_transport_integration_test.go) uses authenticated readiness, independent captured packets and a peer with fixed receive windows. A stack barrier witnesses the actual sender waiting in gRPC write quota. At drain minus one nanosecond the accepted owner remains live without loss; at the original boundary cancellation joins it and returns incomplete delivery. Thirty-two products handed to gRPC remain distinct from thirty-two failed products counted once. Server stream retirement leaves counters and registration unchanged. This measures local handoff, without inferring remote custody.

The nested-owner inventory follows concrete cancellation and join paths. [Connection cleanup](../../internal/pkg/hunter/connection/manager.go) and [source/final-status ownership](../../internal/pkg/hunter/connection/final_status.go) join sender, generation, source and setup owners before replacement. [Heartbeat retirement](../../internal/pkg/hunter/connection/heartbeat.go) joins its cancellation callback and receiver, retires the lane, then releases its connection claim. [Filter subscription](../../internal/pkg/hunter/filtering/manager.go), [packet-pass workers](../../internal/pkg/hunter/connection/packet_pass.go), synchronous shared-policy/media workers and event-control/loss receivers stay within those source owners. The [event client](../../internal/pkg/hunter/eventforwarding/client.go) joins its nested receive and independent loss worker. [Forwarding callback retirement](../../internal/pkg/hunter/forwarding/manager.go) fences new launches after sender completion and joins accepted disconnect callbacks. Policy/destination callbacks retain generation/producer fences during drain. Existing held-receiver, pass-replacement, stale-owner, late-callback and exact-clock regressions accompany these paths.

The [outcome classifier and actual cleanup owner](../../internal/pkg/hunter/shutdown.go) preserve run, terminal, drain and cleanup causes. The new integrations prove actual clean, incomplete and unjoined-deadline behavior; [partial preparation and cleanup failures](../../internal/pkg/hunter/configured_run_test.go), [original-cause cleanup controls](../../internal/pkg/hunter/shutdown_test.go), [finite source plus final-status failures](../../internal/pkg/hunter/offline_lifecycle_integration_test.go), [published policy failures](../../internal/pkg/hunter/raw_policy_drain_test.go) and destination access/storage fault tests preserve the corresponding original causes. The nested-ownership/repeated-stop and outcome/cause requirements are complete. The separate blocked-stage/profile matrix still needs actual held commits, blocked VoIP callbacks and additional combinations; it remains unchecked.

Final verification passes `make test`, including the complete all-tag hunter suite (119.725s), integration (119.160s) and every dedicated LI package. The complete affected all+LI hunter race suite passes (133.958s), alongside repeated focused ordinary/LI race checks for the new cases. Supported non-CUDA role builds, test-package compilation and vet partitions pass. Test source hashes remain unchanged through final qualification, and checks use the committed API schema. Production and manual sources are unchanged in this increment.

<a id="hc-domain-and-shared-workspace"></a>

## Observation-domain typing and shared parser workspace

The domain-map ingress now rejects values that weak decoding could previously turn into another observation domain: booleans, fractions, negative numbers and integers above uint32. Valid zero and full-width identities remain valid; the optional eBPF backend retains its existing narrower range. Hunter and tap validate independent observation maps and RTP admission maps before startup. The selected YAML loader preserves fixed-path key-shape failures from the same bytes it loads, so non-string interface keys cannot acquire authority through Viper's string conversion. Direct untracked `viper.ReadConfig` callers cannot recover erased YAML key types; their remaining values still pass the strict parser.

The [shared strict parser and selected-file regressions](../../internal/pkg/cmdutil/interface_domains_test.go), [hunter preflight and domain partition checks](../../cmd/hunt/interface_domains_config_test.go) and [tap preflight checks](../../cmd/tap/interface_domains_config_test.go) exercise these boundaries. Map-origin metadata follows the selected file map rather than an equal-valued higher-priority override; the loader retains prior map references only during replacement and stores opaque identities afterward.

Generic event HTTP analysis acquires the existing conservative HTTP workspace from the runtime-wide framing ledger before constructing control state. Both directions share the claim; pending headers, close-delimited responses and synchronous projections retain it until their final use. Dedicated HTTP already owns this workspace and is not charged again. SSH parser admission also consumes its existing fixed allowance from the shared ledger while retaining its independent protocol limits. Refusal cannot evict another source's admitted work, and retirement or integrity failure refunds the corresponding claims. These are logical ownership bounds, not heap or RSS measurements; broader parser/worker accounting remains open.

The [HTTP workspace regressions](../../internal/pkg/eventanalysis/generic_http_workspace_test.go) and [SSH competition and retirement checks](../../internal/pkg/eventanalysis/generic_ssh_workspace_test.go) cover actual captured input from multiple sources, refusal before allocation, independent protocol limits, unknown TCP admission, dedicated HTTP compatibility, synchronous terminal projections and release through EOF, expiry, reset, close, conflict and gap retirement.

The [actual RADIUS reconnect regression](../../internal/pkg/hunter/capture_reconnect_integration_test.go) uses the default configured run and real authenticated management/data streams. A request enters the first transport and its response enters the replacement. The capture epoch, RADIUS owner, request-instance evidence and cumulative counter epoch survive. An actual capture restart creates a new epoch, refuses the old response before an ordered selected barrier, then accepts a fresh request/response pair. This qualifies the RADIUS portion only; segmented DNS/SIP/mail and decoder continuity remain open.

Final verification passes the full `make test` entrypoint, including all-tag hunter/integration tests and every dedicated LI package. Complete event-analysis race suites pass three runs in ordinary and LI profiles; complete affected command/configuration LI race suites and repeated focused ordinary/LI configuration and RADIUS reconnect races also pass. Supported non-CUDA builds, test-package compilation, vet partitions and LI implementation exclusion pass. Manual validation passes all 47 checks with all 6,716 current messages translated in German and Catalan; all three editions build, and the changed rendered HTML is checked. The existing gettext/mdBook version warning remains nonfatal. Go source remains unchanged through final verification, which uses the committed API schema.

<a id="hc-owner-packet-queues"></a>

## Owner-qualified packet queue observations

The optional versioned `packet_queues` report now accompanies heartbeat statistics and sealed packet-batch statistics. It exposes independently available capture regular/SIP/output packet slots, capture input payload reservations, forwarding payload reservations and persistent packet-batch channel slots. Each report identifies the actual owner's constructor lifetime. Channel lengths are approximate observations in packets or batches; zero capacity is a measured value, and an absent report or owner is unavailable. The existing `buffer_bytes` field retains its prior meaning.

Input payload reservations account per-record ownership, including pending admission and merger ownership until handoff. Their regular reservation is a subset. Forwarding reservations separate the backing-interval union from conservative disk replay credits under the same pool lock; allocation groups are reported separately. Input and forwarding reservations can overlap, and their limits, repeated receiver reports and source reports must not be added. These observations do not estimate heap or RSS. The forwarding pool and persistent batch channel retain their identities across route or capture-buffer replacement, including when no capture buffer is attached. An allocated idle channel remains an observation of that owner, without implying active use or readiness.

The processor retains a detached current heartbeat observation for status/topology and a separate historical observation from each received batch. Native tap supplies its actual local owners without a network hop. CLI JSON, remote Statistics contributions and selected-hunter Nodes expose these source-scoped reports; no fleet total or health/flow-control decision is derived. Unsupported versions remain visible as detached known fields in JSON and unavailable for interpretation. Diagnostic projections copy known fields recursively and discard unknown raw backing. Original signed/reliable records bypass that projection: replay and recovery preserve their exact original bytes and observations, without refreshing samples or changing receipt authority.

Implementation and regression evidence:

- [x] [Wire messages](../../api/proto/data.proto), [heartbeat status field](../../api/proto/management.proto), [neutral snapshots and known-field projection](../../internal/pkg/packetqueuetelemetry/snapshot.go), [owner-scoped rendering](../../internal/pkg/packetqueuetelemetry/render.go).
- [x] [Capture owner snapshots](../../internal/pkg/capture/packet_queue_snapshot_test.go), [credit/backing accounting and concurrent transfer](../../internal/pkg/payloadbudget/reservation_snapshot_test.go), [persistent run-owner replacement checks](../../internal/pkg/hunter/packet_queues_test.go), [heartbeat snapshot checks](../../internal/pkg/hunter/connection/packet_queues_test.go) and [native local observations](../../internal/pkg/processor/source/packet_queues_test.go).
- [x] [Actual mTLS heartbeat and received-batch separation](../../internal/pkg/processor/packet_queue_telemetry_test.go), [registration and availability checks](../../internal/pkg/processor/hunter/packet_queue_telemetry_test.go), [JSON projection](../../internal/pkg/statusclient/packet_queue_telemetry_test.go), [remote conversion](../../internal/pkg/remotecapture/packet_queue_telemetry_test.go), [all TUI mappings](../../internal/pkg/tui/packet_queues_test.go) and [source/history/viewport rendering](../../internal/pkg/tui/components/packet_queues_test.go).
- [x] [Older-reader and signed-custody compatibility](../../internal/pkg/packetreceipt/packet_queue_compatibility_test.go), [older management reader](../../api/gen/management/packet_queue_compatibility_test.go), [real durable restart with original unknown-field bytes](../../internal/pkg/packetspool/packet_queues_recovery_test.go), [exhaustive diagnostic field allowlist](../../internal/pkg/batchreport/snapshot_test.go) and [detached batch diagnostics](../../internal/pkg/batchreport/packet_queue_telemetry_test.go).

This completes the scoped publication item. The encompassing queue-accounting requirement remains open for partial collector/sender-held slots and other worker/parser stages. No configured limit, performance acceptance target, signed receipt format or admission authority changes.

Final `make test` passes all-tag packages and every dedicated LI package. Complete affected all+LI race suites and custody/recovery race suites pass; focused producer, consumer and TUI checks also pass three ordinary/LI race runs. Supported non-CUDA role builds, test-package compilation, vet partitions and LI implementation exclusion pass. Manual validation passes all 47 checks with all 6,719 current messages translated in German and Catalan; all three editions build, and the changed rendered paragraphs are checked. The existing gettext/mdBook version warning remains nonfatal. Checks isolate unrelated API drafts with committed-schema overlays; the new data/management schema is included. Runtime and test source hashes remain unchanged through final qualification.

<a id="hc-media-rule-preflight"></a>

## Shared media-rule configuration preflight

All hunt and tap profiles and the processor command now resolve the thirteen shared media-rule settings before debug listeners, stores or capture. The [shared reader](../../internal/pkg/cmdutil/media_rules.go) selects one effective configuration object, rejects wrongly typed/null fields without echoing their values, and preserves native integer/decimal-count, strict boolean and string identity semantics. Durations accept checked integer nanoseconds or Go duration strings; a nonzero duration below nanosecond precision cannot become a zero default. Existing zero/default and lifetime/cross-field behavior remains intact, including validation of dormant settings. No flag, environment spelling or configured default is added.

Prepared commands retain the checked settings by value. Runtime publication decodes only the three publisher-specific fields before installing that candidate, so shared settings cannot be weakly decoded again. Publisher source mappings and call lifetimes use the same effective parent object as the former full decoder; a replacement object cannot resurrect an omitted lower-priority source/domain mapping. The compatibility regression compares actual prior decoding across replacement shapes and fails against the earlier per-leaf projection.

Hunter construction and `RunConfigured` also validate existing mode, media policy, processor identity and verified-mTLS requirements before resource acquisition or `BeforeNew`. The common CLI performs those checks after its existing transport/security checks and before debug setup. Runtime setup reuses the same validator; its implicit policy enablement remains at the established point. Actual source/domain installation and authorization remain separate requirements.

Both learned-rule and VoIP notification channels validate capacity against their actual element size before allocation. The shared settings and both store constructors enforce those arithmetic bounds; a wrapped VoIP projection checks its separately supplied capacity before channel allocation or subscriber mutation. This is integer allocation-size validation, without a new operational cap, subscriber-count multiplication or physical-memory guarantee.

Implementation and regression evidence:

- [x] [Strict types, defaults, selected files, aliases, nulls, overrides and cross-field bounds](../../internal/pkg/cmdutil/media_rules_test.go), [all-profile hunter preflight](../../cmd/hunt/media_rules_config_test.go), [all-profile tap preflight and prepared runtime values](../../cmd/tap/media_rules_config_test.go), [processor preflight, candidate reuse and publisher compatibility](../../cmd/process/media_rules_config_test.go).
- [x] [Pure hunter/runtime validator](../../internal/pkg/hunter/media_rules.go), [pre-resource and pre-preparation refusal checks](../../internal/pkg/hunter/media_rules_preflight_test.go), [learned-rule channel representability](../../internal/pkg/learnedrules/subscription_capacity_test.go), [both channel types, dormant bounds and wrapped projection neutrality](../../internal/pkg/mediarules/settings_validation_test.go).

The actual built CLI passes 210 selected-YAML checks across fifteen command profiles: all thirteen invalid fields fail before the deliberate debug fence, while zero/default controls reach that fence. No capture or listener activation is needed. The scoped shared-settings item is complete; publisher-specific typing, broader settings resolution and the encompassing configuration requirements remain open. Wire schemas, durable formats, signing inputs and performance acceptance requirements are unchanged.

Full-suite qualification exposed a readiness assumption in the existing [terminal event-loss integration](../../internal/pkg/hunter/event_final_status_integration_test.go). Registration can become connected before its heartbeat worker installs a lane; freezing an absent lane correctly leaves final status unavailable. The fixture now waits for an actual acknowledged heartbeat before inducing the storage fault. Its original final terminal-loss, exact coverage and open-spool assertions remain intact. Runtime readiness, final-status ownership and reconnection behavior are unchanged.

Final `make test` passes all-tag packages and every dedicated LI package. Complete affected all+LI race suites pass, including the final hunter rerun (130.119s) after its readiness fixture change; focused preflight, typed configuration and heartbeat checks also pass repeated ordinary/LI race runs. Supported non-CUDA builds, test-package compilation, vet partitions and LI implementation exclusion pass. Manual validation passes all 47 checks with all 6,721 current messages translated in German and Catalan; all three editions build, and the changed paragraphs are checked in rendered HTML. The existing gettext/mdBook version warning remains nonfatal. Verification uses committed-schema overlays for unrelated API drafts. Production and test logic remain unchanged through final qualification; the only later source edit clarifies the fixture comment.

<a id="hc-publisher-preflight"></a>

## Complete media publisher configuration preflight

The processor command and all seven tap profiles now resolve and retain the complete publisher candidate before debug listeners or optional capture admission. The [publisher decoder](../../internal/pkg/cmdutil/media_rules.go) strictly checks source lists, native nonempty hunter/interface strings, unsigned decimal uint32 domains and both call lifetimes. Domain zero and the full uint32 maximum remain valid; overflow, signed text, fractions, booleans and explicit nulls cannot become another domain or a duration default. Omitted source fields retain the selected base, while an explicit empty list clears it. Source projection checks the configured endpoint limit and actual element allocation arithmetic before allocating; this adds no operational cap or physical-memory guarantee.

The complete checked candidate owns detached source mappings and the actual node identity. Runtime publication copies that candidate rather than reading publisher fields again. Existing selected-parent replacement semantics, zero defaults, hostname suffixes, deprecated identity flags, disabled identity replacement and wildcard conflict rules remain intact. Tap VoIP's processor media policy still enables publication, with its resulting mapping/identity requirements now checked before optional admission. Unknown source keys retain their existing ignored behavior.

The [pure publisher normalizer](../../internal/pkg/processor/media_config.go) also runs in [processor construction](../../internal/pkg/processor/processor.go) after existing source/security preconditions and before persistent stores or runtime owners. Direct typed callers receive the same source, identity and lifetime checks, including dormant invalid values, before resources open. This changes validation timing and rejects permissive input coercion; publication authority, configured defaults, source mapping meaning and enablement policy are unchanged.

Implementation and regression evidence:

- [x] [Checked source/domain widths, typed lists, ignored keys, duration bounds and atomic target updates](../../internal/pkg/cmdutil/media_rules_publisher_test.go).
- [x] [Processor selected-object compatibility, pre-debug rejection, complete candidate ownership and actual identity defaults](../../cmd/process/media_rules_config_test.go), [all-profile tap rejection, effective enablement, protocol identity defaults and runtime candidate ownership](../../cmd/tap/media_rules_config_test.go).
- [x] [Typed constructor rejection before storage, prior security precedence, existing wildcard/default behavior, detached valid sources and allocation representability](../../internal/pkg/processor/media_rules_preflight_test.go).

The actual built CLI passes 465 selected-YAML checks across the processor and seven tap profiles. Invalid candidates fail before a deliberate debug fence; valid zero/default, full-width domain and enabled-mapping controls reach that fence. A processor-policy VoIP case with optional RTP admission selected rejects missing mappings before attempting admission. These checks establish preflight ordering without claiming successful privileged capture backend execution. Broader configuration resolution remains open; no dependency, wire schema, durable format, signing input or performance acceptance target changes.

Final `make test` passes all-tag packages and every dedicated LI package. Complete affected all+LI race suites pass; focused strict publisher and typed constructor checks also pass three ordinary and LI race runs. Supported non-CUDA builds, test-package compilation, vet partitions and LI implementation exclusion pass. Manual validation passes all 47 checks with all 6,724 current messages translated in German and Catalan; all three editions build, and the new publisher paragraphs are checked in rendered HTML. The existing gettext/mdBook version warning remains nonfatal. Verification uses committed-schema overlays for unrelated API drafts; production and test sources remain unchanged through final qualification.

<a id="hc-queued-boundary-refusals"></a>

## Queued authority-boundary refusals and capture-gate abandonment

Forwarding now records an already-dequeued capture product refused by its existing production or capture gate in `capture_queue_retired_packet_products`. These queue-owned products previously had no diagnostic at those two branches. Gate invocation order, observation-clock behavior, protocol admission and exact payload releases remain unchanged. This adds no new legacy-drop increment and does not classify an unadmitted attempt or infer a shutdown, destination-blocking or authority reason from a boolean result.

For already-queued selected envelopes, `queued_boundary_refused_packet_products` separates terminal opaque authority/evidence validation from the existing ordinary selection-revalidation stage. Hunter records it at seal-time provenance/captured checks and actual sender validation; native tap records the same unclassified refusal branch at sealing and consumer admission. Initial validation, normalization, resource refusal, queue admission failure, RPC error and retirement remain separate. Each rejected envelope leaves its queue once, so partial survivors, repeated flush/cleanup and later consumer checks cannot count it again. Existing drop totals are preserved: the new stage and legacy mixed drop increment share a snapshot barrier and must not be added together.

The optional data `BatchStats` field 26 and management `HunterStats` field 58 retain absence, measured zero, source epoch and sticky saturation. Actual hunter and native source owners measure the population; older collectors/peers remain unavailable. Ordinary selection without its optional recorder falls back only to the prior generic drop, without fabricating a queued-boundary classification. Current heartbeat status and saved received-batch observations remain separate through processor storage/topology, CLI JSON and all remote/TUI mappings. Diagnostic publication changes no health, rate, flow-control, admission or custody decision.

Implementation and regression evidence:

- [x] [Actual queue gates, release/clock boundaries, opaque sender refusal, provenance rejection, initial-admission exclusion, manager replacement and legacy collector controls](../../internal/pkg/hunter/forwarding/queued_boundary_refusals_test.go), [existing complete selection matrix](../../internal/pkg/hunter/forwarding/selection_revalidation_test.go), [paired source snapshots, exact maximum and concurrent sticky overflow](../../internal/pkg/hunter/stats/queued_boundary_test.go).
- [x] [Native seal/consumer partial survival, once-only callback/payload cleanup, opaque evidence, exclusion populations, saturation and detached conversion](../../internal/pkg/processor/source/queued_boundary_refusals_test.go), [neutral adapter presence/detachment](../../internal/pkg/pipeline/grpcadapter/queued_boundary_test.go), [exhaustive known-field projection](../../internal/pkg/batchreport/snapshot_test.go) and [new report controls](../../internal/pkg/batchreport/queued_boundary_test.go).
- [x] [Actual authenticated heartbeat, status/topology, JSON, repeated snapshots and native measured-zero isolation](../../internal/pkg/processor/queued_boundary_telemetry_test.go), [receiver heartbeat/report independence](../../internal/pkg/processor/hunter/queued_boundary_stats_test.go), [remote conversion](../../internal/pkg/remotecapture/queued_boundary_refusals_test.go), [JSON availability](../../internal/pkg/statusclient/queued_boundary_refusals_test.go), [three TUI mappings](../../internal/pkg/tui/queued_boundary_refusals_test.go) and [bounded component rendering](../../internal/pkg/tui/components/queued_boundary_refusals_test.go).
- [x] [Exact older-reader signed batch bytes and receipt verification](../../internal/pkg/packetreceipt/queued_boundary_compatibility_test.go), [older management reader](../../internal/pkg/processorcount/queued_boundary_compatibility_test.go). Altering an original diagnostic value or its presence fails the original receipt; saved artifacts are never refreshed from a current sample.

This completes the scoped queued-boundary/accounting follow-up. Broader stage/reason coverage and queue/worker accounting remain open. No authenticated revocation reason is invented, successful SIP demotion remains nonloss, and no configured limit, dependency, signing format or performance acceptance target changes.

Final `make test` passes all-tag packages and every dedicated LI package. Complete affected all+LI race suites pass, including forwarding/native ownership, processor status, remote/TUI projections and signed custody compatibility; focused counter, forwarding, native and projection regressions also pass three ordinary and LI race runs. Supported non-CUDA builds, test-package compilation, vet partitions and LI implementation exclusion pass. Manual validation passes all 47 checks with all 6,728 current messages translated in German and Catalan; all three editions build, and all four new paragraphs are checked in rendered HTML. The existing gettext/mdBook version warning remains nonfatal. Verification uses committed-schema overlays for unrelated API drafts; all 39 changed Go/schema input hashes remain unchanged through final qualification.

<a id="hc-reliable-replay-payload-budget"></a>

## Reliable replay sender byte ownership

The actual hunter reliable-stream factory now binds the existing run-wide forwarding payload pool into each stream. Replay prepays conservative credit of three times the selected record's actual committed encoded size before the file read. The [store admission API](../../internal/pkg/packetspool/spool.go) selects and admits under its existing lock with a trusted nonblocking callback; waiting for capacity occurs outside that lock. It reads the committed record once, bounded by that exact size, and authenticates, decrypts and decodes the same bytes. An enlarged or changed file cannot allocate according to an untrusted replacement size before its committed hash check.

The reservation covers the identified encoded/decrypted/decoded byte populations and later pending/receipt-copy ownership. Parsed objects, independent protocol/recipe validation, serialization workspace and total Go heap are outside this pool's scope. Credit remains conservative rather than being relabeled as exact backing-array usage. No configured default, operational cap or mandatory relationship between the maximum record size and pool limit is added; admission uses each actual committed record. Temporary pressure retries while existing loss/expiry/destination controls continue. An impossible credit or read error reports failure and keeps custody, subject to the existing independent durable retention policy.

The stream shares one prepaid reservation between its local pending batch and its expected receipt-verification clone. A verified ACK cannot refund the pending sender's ownership while its actual send remains blocked, and sender failure cannot refund an expectation while a control worker can still verify it. Direct configured `Send` prepays only its newly owned expected clone; its input batch remains caller-owned. Local transport retirement is idempotent and distinct from signed session retirement. The connection captures the exact stream in its packet pass and retires it only after its actual sender and control workers join, including finite replacement, retry, failed setup and full cleanup. A delayed old-pass retirement cannot release a replacement's reservation; a half-close or cancellation alone is insufficient.

Implementation and regression evidence:

- [x] [Private/encrypted admission before record reads, exact-size framing/authentication, selected-record locking, error refund responsibility and existing retention](../../internal/pkg/packetspool/read_admission_test.go).
- [x] [Prepaid direct clones, pending/expected sharing, actual signed ACK during blocked send, half-close, pressure with loss progress, impossible records and error/expiry refund paths](../../internal/pkg/hunter/packetforwarding/replay_credit_test.go).
- [x] [Actual sender/receiver join barriers, finite replacement, failed setup and exact-pass cleanup](../../internal/pkg/hunter/connection/packet_stream_retirement_test.go), [actual hunter factory pool reuse, retained bytes across blocked workers, stale retirement and durable reopen](../../internal/pkg/hunter/reliable_stream_lifetime_test.go).

The scoped replay fix also completes the missing queue-payload ownership path identified by the full requirement audit below. Independently retained parser/application state, metadata and slot telemetry remain separate open requirements. No receipt, signature, wire schema, persisted data format, authorization, expiry or configured retention policy changes.

### Complete merger/output/collector payload audit

The full queue-payload requirement spans both distributed hunter and local native processing. Its admission, transfer and retirement evidence is:

| Ownership path | Enforcement and release evidence |
| --- | --- |
| Capture input, merger and output | [Buffer forwarding reservations](../../internal/pkg/capture/packet_buffer_forwarding_payload_test.go) remain held after the separate input lease is released; [lane/merger/output retirement](../../internal/pkg/capture/packet_buffer_retirement_test.go) covers overflow, cancellation and final output cleanup without acknowledging abandoned markers. |
| Hunter collector and persistent memory queue | [Terminal collector/queue paths](../../internal/pkg/hunter/forwarding/payload_budget_test.go) retain the next reference before capture releases its own; [route replacement and shared-array integration](../../internal/pkg/hunter/forwarding_payload_integration_test.go) keep the same run pool and deduplicate actual backing. |
| Best-effort disk replay and sender | [Forwarding payload regressions](../../internal/pkg/hunter/forwarding/payload_budget_test.go) cover pre-read credit, exact decoded-span refinement, impossible credit and partial rollback; blocked send ownership survives pacing and transport cancellation until the actual sender returns. |
| Reliable retained replay and receipt verification | The new store/stream regressions above cover prepaid reads, shared pending/expected ownership, pressure, signed ACKs, read failure, expiry, eviction and cancellation. [Exact-pass cleanup](../../internal/pkg/hunter/connection/packet_stream_retirement_test.go) also joins an unpublished checked-factory error owner before local transport retirement; its final release runs outside lifecycle gates and can reenter admission. |
| Native detection, collector and synchronous processor handoff | [Shared views, policy trimming, overflow, backpressure, successful EOF and cancellation](../../internal/pkg/processor/source/forwarding_payload_test.go) preserve leases through consumer completion; [finite raw/derived coexistence](../../internal/pkg/processor/source/finite_payload_test.go) checks no multiplied allowance or stranded holder. [Processor completion](../../internal/pkg/processor/processor_packet_pipeline.go) runs after-process callbacks and payload release on every exit. |
| Shared allocations and shutdown | [Pool overlap/union and release-order checks](../../internal/pkg/payloadbudget/union_test.go), [encoded metadata spans](../../internal/pkg/payloadbudget/metadata_test.go) and [reservation snapshots](../../internal/pkg/payloadbudget/reservation_snapshot_test.go) prove once-only shared charges and independent credit. Existing source/shutdown regressions plus the new actual sender/receiver barriers retain ownership until joined, including a bounded caller returning while its owner is still alive. |

The separate capture-input byte allowance overlaps the run forwarding pool and must not be added to it. This audit concerns all merger/output/collector queue-payload ownership, rather than just the new reliable subpath. Missing staging/sender slot observations and independently retained protocol or metadata owners do not become measured or complete by this conclusion.

The full merger/output/collector queue-payload requirement and the scoped reliable replay reservation item are complete. Independent parser/application/metadata ownership and slot telemetry remain open.

Final `make test` passes all-tag packages and every dedicated LI package on the corrected factory-error cleanup source. Complete affected all+LI race suites pass, including the final hunter suite (130.585s); complete capture and native-source race suites also pass for the full queue-payload audit. Focused stream/store/lifecycle and exit regressions pass repeated ordinary and LI race runs. Supported non-CUDA builds, test-package compilation, vet partitions and LI implementation exclusion pass. Manual validation passes all 47 checks with all 6,730 current messages translated in German and Catalan; all three editions build, and both new paragraphs are checked in rendered HTML. The existing gettext/mdBook version warning remains nonfatal. Verification uses committed-schema overlays for unrelated API drafts; all 12 final Go input hashes remain unchanged through qualification.

<a id="hc-policy-radius-preflight"></a>

## Strict hunter policy and RADIUS resource preflight

Hunter filter-policy decoding now checks all twelve fields and the existing nested key-reference and replica shapes without weak scalar conversion. It selects the same effective parent object as the previous decoder, preserving selected-file aliases, direct object replacement, typed native configuration and unknown-key compatibility. Strings remain strings; duration input retains native integer nanoseconds and duration strings, including the existing zero/default sentinel. Explicit null, boolean, floating-point, overflowing and nonrepresentable values cannot become omitted defaults. This adds no policy flags or environment aliases and leaves the processor decoder unchanged.

Pure `filterpolicy.NormalizeHunter` reuses the existing profile rules, hunter signing/replica prohibition and LI startup restriction. Checked command configuration rejects them before debug startup; typed Hunter construction rejects them before `Preparation.BeforeNew`, recovery-spool ownership and runtime owners. Shared-policy initialization uses the same validator defensively. Forbidden replicas are not passed through endpoint diagnostics, so malformed addresses, TLS names and duplicates cannot echo their values. Certificate/key loading, cached-policy verification, durable policy state and capture authorization retain their existing initialization and enforcement.

The five shared RADIUS resource counts previously validated decimal text and then reread it through base-detecting getters. Quoted `"010"` passed validation as ten but became eight at runtime; byte limits could change similarly. The corrected resolver retains each checked decimal result through flag, canonical environment, selected-file and default resolution. Existing flag names, `int`/`int64` surfaces, defaults, positive bounds, integer widths and the total-above-candidate relationship remain intact. Shared sniff and tap callers receive the same correction; unrelated identity and duration parsers are outside this increment.

`radius.NormalizeCorrelatorConfig` validates without allocating a correlation owner. Both the shared command resolver and typed Hunter preflight use it; the actual constructor delegates to it before allocating state. Hunter resolves the complete RADIUS candidate before debug startup and consumes it once at runtime. Failed preparation/debug startup clears it, and a subsequent direct entry on a reused command must resolve current settings rather than reuse the preceding execution's candidate.

Implementation and regression evidence:

- [x] [All twelve policy fields, nested reference/replica types, selected YAML, native typed configuration, duration bounds, effective-object replacement and privacy](../../internal/pkg/filterpolicy/hunter_config_test.go), [pure role/default compatibility and malformed replica privacy](../../internal/pkg/filterpolicy/hunter_validation_test.go).
- [x] [Typed rejection before preparation, untouched existing exclusive spool/custody state, normalized defaults and established source/security error priority](../../internal/pkg/hunter/filter_policy_preflight_test.go), [all seven command profiles rejecting before debug/runtime and preserving defaults](../../cmd/hunt/filter_policy_config_test.go).
- [x] [Exact decimal values through all three sources, strict native types, null/overflow, existing CLI types/defaults and valid overrides of malformed lower sources](../../internal/pkg/radiusconfig/resource_counts_test.go), [pure normalization/constructor compatibility and no clock invocation](../../internal/pkg/radius/correlator_config_test.go). Running the leading-zero regression against the preceding resolver fails with expected ten versus actual eight for YAML, environment and flags.
- [x] [RADIUS rejection before debug, checked candidate ownership, repeated execution, direct entry, failed preparation and debug-failure retirement](../../cmd/hunt/radius_config_test.go).

These scoped configuration requirements are complete; the broad all-setting typing, early-validation and diagnostics rows remain open. Other known families, including the HTTP-header enrichment boolean and unused best-effort spool keys, are not claimed by these changes. No configured limit, durable/wire format, cryptographic rule, selection authority, dependency or performance acceptance target changes.

Final `make test` passes all-tag packages and every dedicated LI package on the corrected privacy and candidate-retirement source. Complete affected all+LI race suites pass, including the hunter suite (138.233s); focused policy, library and RADIUS regressions also pass three ordinary and LI race runs. Supported non-CUDA role builds, test-package compilation, vet partitions and LI implementation exclusion pass. All 688 real CLI preflight probes pass across ordinary/LI binaries and all seven hunter profiles, including exact decimal sources, valid overrides, early rejection and value-free errors. Manual validation passes all 47 checks with all 6,732 current messages translated in German and Catalan; all three editions build, and both new paragraphs are checked in rendered HTML. The existing gettext/mdBook version warning remains nonfatal. Verification uses committed-schema overlays for unrelated API drafts; all 16 final Go input hashes remain unchanged through qualification.

<a id="hc-packet-fields-owned-enrichment"></a>

## Complete raw-packet field preflight and owned analysis switches

The remaining raw-packet destination, receipt-certificate, spool directory/protection/exhaustion and key-reference fields now use a strict typed projection from the effective packet object. The projection deliberately excludes the already checked delivery profile, receipt scope and six resource controls: malformed lower-source representations of those fields cannot override their valid selected values. Existing file aliases, replacement-object semantics, typed native references, field spellings and unknown-key compatibility remain intact. Nulls, scalar/list/object coercions and NUL text fail with value-free diagnostics before debug startup.

Pure packet-profile normalization now applies the existing destination, protection and reference rules before resourceful preparation. Best-effort packets reject spool exhaustion settings and key references that were previously accepted but unused. Private raw storage also rejects a legacy-only key mapping. Reliable encrypted storage validates every reference before any key read. The shared `securestore.ValidateKeyConfig` preserves the existing key-ID alphabet/width, four-prior-key bound, duplicate-ID refusal and explicit configured legacy membership; `LoadKeyring` reuses it before I/O and retains actual key-material and file-identity checks. Direct spool conversion preserves its independent profile/certificate API while checking storage/source/receipt-scope shape before loading keys.

Encrypted Hunter policy uses the same pure reference checks before preparation or debug setup. Both policy and packet decoders enforce the existing prior-key bound before allocating copied lists; policy replicas are not subject to that unrelated cryptographic bound. No limit, default, format or authorization rule is added.

`logs.include_http_headers` now resolves strictly from its canonical environment, selected YAML and existing false default into `hunter.Config.IncludeHTTPHeaders`. Typed callers provide the field explicitly. Registration's sensitive-enrichment declaration, retained event-session policy, actual analysis and packet forwarding consume that same owned value rather than four independent global samples. Existing pending-session compatibility prevents a changed typed value from silently relabeling retained events. Processor negotiation and the wire schema are unchanged.

Selected legacy `dns.detect_tunneling` fallback is now strict for every hunter profile. Canonical DNS-notice configuration retains precedence even over a malformed legacy value, including the dedicated DNS resolver. Explicit false, the existing processor-command fallback, dedicated enabled omission and other-profile disabled omission retain their meanings. Applying the checked boolean snapshot no longer reads those global switches again.

Implementation and regression evidence:

- [x] [Strict packet strings, native/nested references, null/object/list shapes, detached copies, parent replacement, excluded checked fields and pre-copy four-key boundary](../../cmd/hunt/packet_delivery_config_test.go), [all-seven-profile early type/applicability/reference refusal](../../cmd/hunt/packet_delivery_preflight_test.go).
- [x] [Pure packet defaults, existing bounds, ineffective best-effort settings, private legacy mapping and direct conversion before key I/O](../../internal/pkg/hunter/packetforwarding/config_preflight_test.go), [all references validated before an absent active key can be read](../../internal/pkg/securestore/key_config_test.go), [typed Hunter refusal before preparation and stores with valid transport configuration](../../internal/pkg/hunter/packet_profile_preflight_test.go).
- [x] [Policy four/five-key decoder controls](../../internal/pkg/filterpolicy/hunter_config_test.go), [pure full-reference checks with unopened files and unchanged processor validation](../../internal/pkg/filterpolicy/hunter_validation_test.go).
- [x] [Strict source selection, canonical DNS precedence/defaults and detached application](../../cmd/hunt/owned_boolean_config_test.go), [all-seven-profile rejection/projection before debug](../../cmd/hunt/analysis_boolean_preflight_test.go).
- [x] [Actual registration metadata under opposite global settings](../../internal/pkg/hunter/connection/header_snapshot_test.go), [actual HTTP analysis through dispatcher and spool, packet-forwarding configuration, retained-session reopen and changed-policy refusal under later global mutation](../../internal/pkg/hunter/header_snapshot_test.go).

This closes the scoped packet-field/key-reference and owned analysis-switch work. Broader all-setting resolution, diagnostics and integrated requirements remain open. The existing command-string fallback and other roles' analysis parsing are not reclassified as covered by strict hunter boolean decoding.

Final `make test` passes all-tag packages and every dedicated LI package. Complete affected all+LI race suites pass across command configuration, Hunter and every Hunter subpackage, filter policy and secure storage; focused decoder, storage, policy and actual enrichment tests also pass three ordinary and LI race runs. Supported non-CUDA role builds, test-package compilation, vet partitions and LI implementation exclusion pass. All 770 real CLI preflight probes pass across ordinary/LI binaries and all seven hunter profiles, including valid private/encrypted controls, malformed references, pre-copy bounds, canonical precedence and value-free early rejection. Manual validation passes all 47 checks with all 6,734 current messages translated in German and Catalan; all three editions build, and all three changed messages are checked in rendered HTML. The existing gettext/mdBook version warning remains nonfatal. Verification uses committed-schema overlays for unrelated API drafts; all 23 final Go input hashes remain unchanged through qualification.

<a id="hc-capture-lifetime-continuity"></a>

## Capture-lifetime analysis across actual transport replacement

The full named-owner audit found a concrete distinction between retaining a native
processor and retaining its analysis namespace. Hunter already kept its native
processor, application detector, DNS analyzer and RADIUS owner outside replaceable
packet streams. However, every new best-effort forwarding manager allocated a new
capture-policy generation. Native DNS, TLS and mail deliberately include that
generation in their framing/session keys. A transport-only reconnect therefore
split an unfinished message even when the physical capture epoch, processor and
policy were unchanged.

The [run-owned capture-policy state](../../internal/pkg/hunter/forwarding/capture_policy_state.go)
now preserves the generation across those replacements. It retains only a policy
digest, generation and current producer token, with bounded in-flight operation
ownership. A checked replacement waits for admitted mutations without holding a
state or manager lock, and setup cancellation can end that wait. Superseded
producers cannot admit, mutate or seal new work. Explicit capture-policy
publication still invalidates earlier evidence before the callback; failed
publication cannot restore an old generation. Ordinary matcher-only changes retain
their existing predicate-lifetime revalidation. Reliable transport-only senders do
not claim the capture producer token. [Hunter construction](../../internal/pkg/hunter/hunter.go)
and [all packet forwarding configurations](../../internal/pkg/hunter/reliable_packets.go)
use the same run owner.

The new-epoch HTTP control exposed a second, independent ownership error in the
[retained-original store](../../internal/pkg/http/hunter_ownership.go). A completed
HTTP-only original could remain behind an older unfinished connection's global
publication frontier after its own worker finalized. The later packet-local
selection probe correctly found no independent proof, but then discarded that
already ready semantic candidate before `AcquireReady` could use its completed
HTTP evidence. The rollback now preserves a finalized original only when it is
already ready; rejected or incomplete input cannot gain selection or be revived.
[Accepted/rejected/incomplete store controls](../../internal/pkg/http/hunter_buffer_test.go)
and [actual ordered publication behind an unfinished predecessor](../../internal/pkg/http/hunter_publication_test.go)
fail before the fix and pass afterward. This corrects retained-original ownership,
not the shutdown coordinator or capture authorization.

A generation remains provenance rather than authorization. Signed policy, lease
expiry, current selection, destination access, physical capture epochs and the
existing shutdown fences still govern admission and final handoff. Real capture
restart publishes a new physical epoch; native source keys prevent new input from
borrowing prior framing or associations. Finite replay additionally joins the old
pass and reconstructs native owners before admitting the next pass. Neither
transport replacement nor a new analysis pass resets the run's cumulative source
counter owner.

The evidence spans the complete requirement rather than only the corrected native
namespace:

| Owner | Production boundary and assertion evidence |
| --- | --- |
| Shared native lifetime and producer fencing | [Capture protocol passes](../../internal/pkg/hunter/capture_protocol_pass.go) construct once and rearm only after joined finite-pass retirement. [Transport finalization](../../internal/pkg/hunter/http_forwarding.go) preserves native owners on connection-only cancellation; [connection cleanup](../../internal/pkg/hunter/connection/manager.go) joins and closes the forwarding owner. [Generation, superseded-owner, canceled setup, failed publication and actual packet-consumer tests](../../internal/pkg/hunter/forwarding/capture_policy_state_test.go) cover the new boundary; [retired mutation tests](../../internal/pkg/hunter/forwarding/retired_boundary_test.go) retain existing close semantics. |
| DNS analysis, request/response association and split TCP | [Shared analyzer ownership and metadata publication](../../internal/pkg/hunter/dns_selection_hunter.go) borrow the capture analyzer; [native framing](../../internal/pkg/dns/packet_scope.go) keeps physical source and checked prefix separate from capture-policy generation. [Existing analyzer lifetime tests](../../internal/pkg/hunter/dns_capture_lifetime_test.go) assert cumulative evidence across replacement and fresh evidence after actual restart or exclusion-driven reopen. [New actual reconnect tests](../../internal/pkg/hunter/dns_reconnect_integration_test.go) exercise query/response timing and split TCP, with old-epoch negatives and fresh positive controls. The split-frame negative uses the supported live observation clock and ordinary configured idle expiry, driven by subsequent input, to settle the old predecessor before checking later originals. |
| RADIUS correlation and diagnostics | [Hunter configuration](../../internal/pkg/hunter/reliable_packets.go) injects the same capture processor into best-effort and reliable producers; route retirement cannot close a borrowed owner. [Actual configured reconnect and restart](../../internal/pkg/hunter/capture_reconnect_integration_test.go) preserve the request instance, inherited evidence and counter epoch for the same source, then reject old association after restart. [Ambiguity, malformed input, capacity policy and exclusion reopen](../../internal/pkg/hunter/radius_capture_lifetime_test.go) retain their separate counter and resource semantics. |
| SIP, call/media state and run counters | [Hunter call keys](../../internal/pkg/voip/hunter_call_scope.go) and [physical stream namespaces](../../internal/pkg/voip/voip_packet_processor.go) carry the immutable capture epoch; logical mirror grouping does not erase it. [Actual split SIP reassembly](../../internal/pkg/voip/hunter_live_stream_test.go) cannot join different epochs, and [call/endpoint lifetime tests](../../internal/pkg/voip/hunter_call_scope_test.go) preserve exact ownership. [Native pass rebuilds](../../cmd/hunt/capture_protocol_pass_test.go) replace the tracker, clock and reassembly owner; [RTP attribution](../../cmd/hunt/voip_attribution_test.go) and [TCP diagnostics](../../cmd/hunt/voip_tcp_diagnostics_test.go) retain their run epochs and cumulative counts across those rebuilds. |
| SMTP, POP3, IMAP and TLS native state | [Mail session keys](../../internal/pkg/email/email_packet_processor.go) and [TLS framing keys](../../internal/pkg/tls/packet_stream.go) include physical source, checked prefix and capture-policy generation. [Eight actual reconnect/restart cases](../../internal/pkg/hunter/native_stream_reconnect_test.go) preserve unfinished TLS and mail through transport replacement, reject an old prefix/new-epoch suffix and accept fresh exchanges. Native finalization and delivery barriers assert exact selected originals, original bytes/timestamps, stable processor construction and released reservations. [Finite POP3](../../internal/pkg/hunter/pop3_finite_lifecycle_test.go) and [IMAP](../../internal/pkg/hunter/imap_finite_lifecycle_test.go) separately recreate completed native owners. |
| HTTP native state | [Capture-owned HTTP setup and finalization](../../internal/pkg/hunter/http_forwarding.go) are separate from stream ownership. [Actual segmented HTTP reconnect tests](../../internal/pkg/hunter/http_reconnect_integration_test.go) cover retained prefix, stable factory/processor, actual restart and fresh positive controls with joined native EOF and delivery barriers. The finalized-ready original regression above also verifies the store and actual publication boundaries directly. |
| Decoder, flow cache and SIP promotion | [Application detection](../../internal/pkg/hunter/application_filter.go) calls [source- and checked-prefix-scoped detector lookup](../../internal/pkg/detector/detector.go). The physical epoch is part of that namespace, independently of the stream owner. [Live cache/promotion isolation](../../internal/pkg/detector/live_scope_test.go), [file cache/reset isolation](../../internal/pkg/detector/native_scope_test.go) and [application analysis reset](../../internal/pkg/hunter/application_analysis_reset_test.go) cover retained classifications, shared limits and pass reset without policy renewal. Capture-owned IP fragment and ESP interpretation state is allocated by [actual capture initialization](../../internal/pkg/capture/capture.go), outside packet-stream construction. |
| Shared tap path and actual replay boundaries | [LocalSource](../../internal/pkg/processor/source/local.go) owns capture analysis independently of upstream forwarding. [Joined replay rearm](../../internal/pkg/processor/source/offline_pass.go) resets source clocks, RADIUS, call-filter and SMS state; [tap runtime rearm](../../cmd/tap/runtime.go) resets application analysis and installs a fresh native pass before activation. [Replay ownership/identity tests](../../internal/pkg/processor/source/offline_pass_test.go), [stable source totals with fresh epochs](../../internal/pkg/processor/source/replay_pass_identity_test.go), [tap SIP routing](../../cmd/tap/voip_live_call_scope_test.go), [fresh call lifetime](../../cmd/tap/capture_protocol_pass_test.go), [mail rearm](../../cmd/tap/email_capture_test.go) and [RADIUS source/epoch isolation](../../internal/pkg/processor/source/radius_source_scope_test.go) exercise the meaningful shared path. Tap has no hunter packet-stream replacement to emulate. |

The [new shared transport fixture](../../internal/pkg/hunter/capture_reconnect_fixture_test.go)
uses default `RunConfigured`, actual native providers and authenticated management
and data streams. It disconnects the real TCP connection and waits for the
published replacement forwarding owner, while asserting unchanged processor,
physical capture epoch and source counter epoch. Packet fixtures enter the actual
activated capture buffer; this is not a live-interface or hardware capture claim.
The TLS same-capture case fails against the preceding manager implementation with
zero forwarded originals instead of two. Both DNS cases likewise fail their
same-capture generation assertion against the preceding implementation. These
behavioral baselines run the actual new transport regressions with the preceding
production generation logic, rather than changing the expected result.

Focused qualification passes the complete forwarding ordinary race suite three
times (21.604s) and the focused LI policy/retirement races three times (1.089s).
Both actual DNS cases pass normal (0.031s), ordinary race three times (1.312s) and
LI race three times (1.303s). All eight TLS/SMTP/POP3/IMAP actual transport cases
pass ordinary and LI races three times. Actual HTTP and RADIUS controls pass
normal (0.054s); the complete HTTP package passes ordinary and LI races three
times (2.095s/2.170s) after the finalized-ready fix.

This source audit and the verified integration evidence supersede the earlier
RADIUS-only scope statement. The full named capture-lifetime analysis requirement
and its reconnect/new-epoch verification are complete. Other shutdown,
blocked-stage, parser/resource and optional-kind matrices remain independent and
open where marked. No wire/durable format, configured resource limit, default,
authority or performance acceptance target changes.

Final `make test` passes all-tag packages and every dedicated LI package,
including Hunter (121.539s), integration (125.531s) and LI (48.053s). Complete
Hunter and subpackage race suites pass three runs in ordinary and LI profiles
(393.416s/399.198s). All supported non-CUDA role builds, test-package compilation,
vet partitions and LI implementation exclusion pass. The twelve final Go input
hashes remain unchanged through qualification, using committed-schema overlays
for unrelated API drafts. No manual or operator configuration changes are needed
for these continuity and retained-original corrections.

<a id="hc-event-delivery-diagnostics"></a>

## Reliable event delivery and retention observations

Reliable events now expose client-owned, saturating delivery counters separately
from spool loss metadata. [Actual send and ACK accounting](../../internal/pkg/hunter/eventforwarding/delivery_counters.go)
uses a fresh diagnostic epoch for each client and preserves it across stream
replacement. Send attempts include failed calls; repeat and unclassified subsets
use a constant-space highest-sequence classifier without reconstructing history.
ACK progress counts actual committed record/event retirement, including a commit
followed by physical cleanup failure. Accepted ACK controls, repeated cumulative
ACKs, nonadvancing observations and independent loss reports remain distinct,
overlapping populations. Independent report success never acknowledges ordinary
custody. These diagnostics do not control admission, health or delivery.

[Spool status](../../internal/pkg/hunter/eventspool/status_age.go) samples logical
record bytes, physical retained/cleanup-pending record bytes and pending records
without I/O, expiry or cleanup. Age comes from ephemeral elapsed-time origins
established after commit; recovery reports `restored_unknown`. Wall-clock
retention remains independent. A staged uncertain checkpoint cannot establish
the active record set: `retention_available` is false even if older loss metadata
is readable. Ordinary journal uncertainty preserves observations of the existing
committed set. Version and availability qualify the new gauges separately from
loss metadata. Manifest, journal and lock bytes are outside physical record bytes.

Evidence follows the actual boundaries:

| Boundary | Regression evidence |
| --- | --- |
| Send, replacement, blocked/error handoff, final fence, exact ACK retirement, independent reports, all counter overflows and coherent snapshots | [Delivery counters](../../internal/pkg/hunter/eventforwarding/delivery_counters_test.go) |
| Passive elapsed age, wall changes, restored records, eviction/refusal, uncertain commit, committed maintenance failure and concurrent snapshots | [Spool age and outcomes](../../internal/pkg/hunter/eventspool/status_age_test.go) |
| Real retained/replayed events, destination-blocked failover, fresh client epoch and actual committed ACK | [Authenticated destination failover](../../internal/pkg/hunter/event_destination_failover_integration_test.go) |
| Producer mapping and detached protobuf values | [Hunter status](../../internal/pkg/hunter/event_loss_status_test.go) |
| Actual collector, authenticated heartbeat, current status/topology and compact/pretty JSON; missing/replaced values and detached nested fields | [Processor RPC projection](../../internal/pkg/processor/event_loss_delivery_rpc_test.go) and [remote projection](../../internal/pkg/remotecapture/event_loss_status_test.go) |
| Source-scoped Nodes/Statistics with no local traffic, unsupported versions, zero/unavailable values, independent epochs, saturation and sanitized text | [Remote rendering](../../internal/pkg/tui/components/event_loss_delivery_test.go) |

The raw packet counterpart already has [delivery observations](../../internal/pkg/hunter/packetforwarding/delivery.go),
[actual send/receipt tests](../../internal/pkg/hunter/packetforwarding/delivery_test.go),
[passive age/recovery tests](../../internal/pkg/packetspool/status_age_test.go),
[hunter state tests](../../internal/pkg/hunter/raw_packet_state_test.go) and
[processor RPC tests](../../internal/pkg/processor/raw_packet_status_rpc_test.go).
This completes the named reliable progress/attempt/retention diagnostic item for
both profiles. It does not complete the other source-stage accounting rows.

<a id="hc-mail-page-budget"></a>

## Shared mail page and saved-context ownership

[Standalone readers](../../internal/pkg/email/page_retention.go) and
[hunter mail buffering](../../internal/pkg/email/page_retention_hunter.go) now
charge native reassembly page capacity and known saved-context backing before
copying. Both directions and SMTP/POP3/IMAP share the existing session and
aggregate byte owner. Saved contexts are charged once across multiple pages;
pins retain their session until the last page releases it. A connection's
canonical namespace digest remains charged for its entire lifetime and pages
borrow that same backing. Unknown external contexts cannot obtain saved-page
retention by presenting a small descriptor with arbitrary backing. Immediate
scalar assembly keeps its existing behavior. Existing page-count caps remain.

[Direct ownership/KeepFrom tests](../../internal/pkg/email/page_retention_test.go),
[actual standalone and multiprotocol bindings](../../internal/pkg/email/page_retention_standalone_test.go)
and [actual hunter native streams](../../internal/pkg/email/page_retention_hunter_test.go)
cover cross-protocol pressure, preservation of already admitted work, queued gap
delivery, EOF, conflict, refusal, context deduplication, canonical backing sharing,
and refunds after consumption, End/Close and joined retirement. The complete
email package passes normal and three ordinary/LI race runs on the corrected
namespace-lifetime charge.

The broad parser/metadata accounting row stays open. In particular,
[`grpcadapter.MetadataFromProto`](../../internal/pkg/pipeline/grpcadapter/adapter.go)
marshals payload and clones Details before generic DNS/TLS/mail callbacks reach
forwarding-pool admission. SIP has a separate pre-encoding reservation; this
increment does not generalize it. Existing parser/projection and reader bounds
plus these new native page charges do not establish that missing transient
encoding admission. No new resource default, operational cap or RSS guarantee
is introduced.

<a id="hc-joined-shutdown-implementation"></a>

## Joined shutdown implementation audit

The implementation row for capture fencing, accepted analysis finalization,
delivery settlement and joins before store close is complete. The
[coordinator](../../internal/pkg/hunter/shutdown.go) fences admission/setup on the
first stop, quiesces capture, closes accepted inputs, waits for native production
and seals the delivery frontier. Drain cancellation ends remote waiting without
retiring unacknowledged durable records. Actual resource-owner completion stays
separate from a caller's deadline result; a timed-out join cannot release stores.
The [hunter owner](../../internal/pkg/hunter/hunter.go) and
[connection owner](../../internal/pkg/hunter/connection/manager.go) join source,
sender, receiver, control and dispatcher/sink workers before resource close.

Existing real [DNS/mail callbacks](../../internal/pkg/hunter/shutdown_native_integration_test.go),
[HTTP/TLS callbacks](../../internal/pkg/hunter/shutdown_http_tls_integration_test.go),
[backpressured gRPC sends](../../internal/pkg/hunter/shutdown_transport_integration_test.go),
[final heartbeats](../../internal/pkg/hunter/shutdown_heartbeat_integration_test.go),
[deadline/exclusive-store ownership](../../internal/pkg/hunter/shutdown_test.go)
and [nested control retirement](../../internal/pkg/hunter/connection/heartbeat_retirement_test.go)
support those implementation boundaries. The encompassing blocked-stage
verification row stays open: an actual blocked capture `ReadPacketData` and
actual blocked spool commit still need default-run evidence. Holding an ACK
does not prove a blocked commit, and a surrogate callback does not prove a
blocked capture read.


Final qualification for these three updates passes full `make test`, including
the all-tag and dedicated LI packages, and complete affected ordinary/LI race
suites. Focused event forwarding/spool, mail and consumer suites pass three
ordinary/LI race runs. Supported non-CUDA builds, test-package compilation, vet
and LI implementation exclusion pass. A concurrent full-suite attempt hit a
localhost port collision; an isolated rerun passes with unchanged source. The
Nodes hidden-update test scrolls the actual bounded viewport to reach details
below the overview while preserving its synchronization and clean-preparation
assertions. Manual checks pass all 47 cases, both catalogs translate all 6,738
current messages, all three editions build, and every new message is verified
in rendered HTML. The existing gettext/mdBook version notice remains nonfatal.
All 35 final Go source hashes remain unchanged through qualification; unrelated
API drafts are isolated with committed-schema overlays.


<a id="hc-normalized-metadata-ownership"></a>

## Metadata normalization and retained parser ownership

Generic hunter and native tap normalization now reserves the existing forwarding
allowance before encoding or cloning. The cost includes the encoded span,
detached summary/Details string backing and logical descriptors. Encoded bytes
transfer atomically to the array union; the residual metadata allowance stays
charged through the final consumer. A replacement prepays both representations
before releasing the old one. Normalization does not claim queue admission or
skip original, analysis or RADIUS byte ownership. Constructor failures and
terminal pre-queue refusals refund preparation without releasing independent
original contributors; terminal envelopes cannot be reused.

The implementation is in [metadata credit](../../internal/pkg/payloadbudget/metadata.go),
[envelope preparation and transfer](../../internal/pkg/pipeline/prepared_metadata.go)
and the [budgeted adapter](../../internal/pkg/pipeline/grpcadapter/metadata_budget.go).
[Credit tests](../../internal/pkg/payloadbudget/metadata_credit_test.go) cover
separate reservation populations, existing-array deduplication and exact refunds.
[Envelope tests](../../internal/pkg/pipeline/prepared_metadata_test.go) cover
raw/RADIUS admission, new-before-old replacement, failure rollback, independent
owner transfer and concurrent final release. [Adapter tests](../../internal/pkg/pipeline/grpcadapter/metadata_budget_test.go)
prove refusal before invalid UTF-8 encoding, detached referents, nil compatibility
and constructor cleanup after a composed setter installs metadata then fails.

[Actual immediate hunter consumption and blocked send](../../internal/pkg/hunter/forwarding/metadata_preparation_test.go)
and [retained/observed callbacks](../../internal/pkg/hunter/metadata_forwarding_test.go)
exercise the real preparation-to-queue boundary and setup, policy, association and
payload refusals. [Native source admission](../../internal/pkg/processor/source/metadata_budget.go)
checks raw backing plus old/new metadata coexistence before each finite wait,
flushes partial predecessors outside producer locks and returns an explicit
resource error for impossible coexistence. [Native regressions](../../internal/pkg/processor/source/metadata_budget_test.go)
cover rejection refunds, replacement, live/finite consumer retention and changing
raw holders. The [actual tap-to-processor PCAP test](../../cmd/tap/forwarding_payload_integration_test.go)
uses exactly one complete record allowance, including normalization, and retains
all four original packets and timestamps through finite EOF without timer flush.

SMS decisions can require future packets. Before the controller retains an
entry, the identical normalized representation transfers to its existing shared
SIP owner, admitting that owner before releasing forwarding preparation. Rewrites
retain their existing nonwaiting SIP-prepaid path with borrowed string referents;
legacy SIP projection contracts are unchanged. This avoids pinning the finite
input allowance or introducing a generic metadata wait under the controller's
mutex. [SMS regressions](../../internal/pkg/processor/source/sms_metadata_budget_test.go)
cover pending multipart completion, selection refusal, close, both SIP quota
axes, missing bounded owners, nil-pool compatibility, and an actual two-record
raw PCAP through the native VoIP adapter to completion and EOF with exact bytes
and times. Fixtures using bounded SMS now inject the same shared owner as real
tap composition; existing selection/replay assertions remain.

Forwarding queue telemetry version 2 adds a distinct optional metadata allowance,
including measured zero. Its checked equation is backing union + disk replay
credit + metadata allowance = reserved bytes. Version 1 remains readable with
its original two-term equation and absent metadata field; unsupported versions
remain unavailable. [Projection and rendering tests](../../internal/pkg/packetqueuetelemetry/metadata_test.go)
cover presence, overflow, detached clones and source scope. [Older-reader signed
compatibility](../../internal/pkg/packetreceipt/packet_queue_metadata_compatibility_test.go)
verifies exact nested unknown-field retention, unchanged signed bytes/receipts
and rejection of retrofitted field presence. Current heartbeat observations and
historical received batches retain their separate meanings through processor,
JSON and remote views. None of these observations controls health or custody.

The ownership audit closes the named pending-metadata/SMTP/SSH/reader/SIP item.
It follows the complete listed populations rather than inferring completion
from the adapter change alone:

| Retained population | Current owner and assertion evidence |
| --- | --- |
| Generic, DNS, TLS and HTTP pending metadata | [Shared analysis retention](../../internal/pkg/eventanalysis/analysis_retention.go), [DNS retention](../../internal/pkg/eventanalysis/dns_retention.go), [TLS retention](../../internal/pkg/eventanalysis/tls_retention.go) and [HTTP retention](../../internal/pkg/eventanalysis/http_retention_workspace.go) prepay decoder/context/projection storage through synchronous emission. Existing decoder-before-selector, queued-page context, hello/projection refusal and multi-source EOF/reset/close tests qualify those lifetimes. The new normalization regressions above cover their independent transport representation. |
| SMTP previews, control, file and derived metadata | [Application retention](../../internal/pkg/eventanalysis/smtp_application_retention.go), [control retention](../../internal/pkg/eventanalysis/smtp_control_retention.go), [file retention](../../internal/pkg/eventanalysis/smtp_file_retention.go) and [native parser retention](../../internal/pkg/email/smtp_parser_retention.go) cover lines, folded headers, UTF-8 previews and projections. Existing tests verify tiny fields detach from large backing, new/old preview coexistence, refused projection publishes nothing and concurrent incomplete state shares the aggregate allowance. |
| SSH parser/probe/banner state | [SSH reassembly](../../internal/pkg/eventanalysis/ssh_reassembly.go) charges its existing bidirectional parser/probe/string/context allowance to the shared runtime ledger. Generic SSH workspace tests cover competition with HTTP, failed admission rollback, terminal synchronous projection and native close/abort refunds. |
| Reader queues, pumps, parser/handoff state and queued pages | [Reader resource owner](../../internal/pkg/email/reader_resource.go), [reader connections](../../internal/pkg/email/reader_connection.go) and [page ownership](../../internal/pkg/email/page_retention.go) share session/aggregate allowances across protocols and directions. Existing reader and new mail-page tests qualify callback/EOF retention, refusal without eviction, saved contexts, KeepFrom/conflict and exact release. The [mail-page update](#hc-mail-page-budget) supplies the complete native/hunter references. |
| SIP workers, parsers, projections and SMS | [SIP retention](../../internal/pkg/voip/sip_retention.go), [worker/parser ownership](../../internal/pkg/voip/tcp_stream.go), [metadata retention](../../internal/pkg/voip/sip_metadata_retention.go) and [synthesis retention](../../internal/pkg/voip/tcp_sip_synth.go) cover channel/read/replay/parser/page/projection handoffs under the configured shared owner. Existing before-SG-copy, reader comparison release, joined parser lease, factory sharing, page descriptor and both-direction conflict regressions qualify these owners; the SMS transfer tests above cover the added normalization dependency. |

Generic `protocolmeta.Enrich` input remains synchronous packet-bounded producer
scratch; it is not retained by the queue. This audit does not claim a global
allocator/RSS bound, include unrelated transport/encryption scratch, or close the
broader TCP accounting/conflict rows. No new configured limit, default, eviction
policy, signing format, delivery authority or performance target is introduced.


Final qualification passes full `make test`, including all-tag packages and every dedicated LI package, plus complete affected ordinary and LI race suites. Focused metadata core, native source and queue/consumer regressions pass three ordinary and LI race runs. Supported non-CUDA role builds, test-package compilation, vet partitions and LI implementation exclusion pass. Existing finite-output fixtures now budget the full normalized representation; bounded SMS fixtures use the same shared SIP owner as actual tap composition while retaining their selection, replay and output assertions. Manual validation passes all 47 checks with all 6,739 current messages translated in German and Catalan; all three editions build, and the changed paragraphs are verified in rendered HTML. The existing gettext/mdBook version warning remains nonfatal. All 50 final Go source hashes remain unchanged through qualification, using committed-schema overlays for unrelated API drafts.


<a id="hc-complete-tcp-retained-owners"></a>

## TCP retained owners and conflict boundaries

The complete TCP ownership review found one remaining packet-mode HTTP gap:
copied reader payload was charged, but the dynamic chunk and comparison-range
descriptors used the legacy reader without an aggregate claim. The
[HTTP factory](../../internal/pkg/http/tcp_factory.go) now opts an attached
[retention provider](../../internal/pkg/http/stream_observer.go) into the existing
[tracked reader](../../internal/pkg/capture/tcpstream_retention.go).
[The HTTP observer](../../internal/pkg/http/hunter_processor_stream.go) obtains
independent directional claims from its existing shared HTTP store. The reader
prepays fixed storage, chunks and replacement range arrays before allocating or
copying. Its last pump, queued chunk and comparison references govern release;
semantic invalidation alone cannot refund a blocked pipe write. The observer no
longer charges the same copied payload through its framing claim. Parser/control
workspace, raw originals, owner edges, selection proofs and normalized transport
metadata retain their independent existing reservations.

[Actual HTTP reader regressions](../../internal/pkg/http/hunter_reader_retention_test.go)
hold directional workers before their first read. Two physical sources compete
for the same aggregate allowance. Splitting a retained comparison range exhausts
metadata without adding payload, fences only the affected generation and leaves
the other source's original intact. The reverse-reader case refuses before a
second worker or pipe is allocated. Releasing pressure cannot revive the failed
generation; joined close returns every claim and original. Existing unconfigured
observer/CLI reader behavior remains compatible; this does not introduce a new
resource setting or a process-wide allocator bound.

The audit follows the relevant hunter/tap owners across packet and event modes:

| Population | Shared owner and evidence |
| --- | --- |
| Native pending/KeepFrom pages and saved contexts | [Native page preflight](../../internal/pkg/reassembly/page_retention.go) reserves before checkout/copy and refunds both directions on conflict, replacement and terminal flush. [Page tests](../../internal/pkg/reassembly/page_retention_test.go) exercise exact capacity, refusal without allocation, saved-page retirement and provisional-context rollback. Each protocol installs its existing owner rather than a new per-interface budget. |
| Generic and dedicated event TCP | [Runtime-wide analysis ledger](../../internal/pkg/eventanalysis/analysis_retention.go) and the DNS/HTTP profile ledgers cover native descriptors, pages, framing buffers, contributor/context marks, sequence ranges and temporary replacement coexistence. [Generic tests](../../internal/pkg/eventanalysis/generic_retention_test.go), [HTTP tests](../../internal/pkg/eventanalysis/http_retention_test.go), [DNS tests](../../internal/pkg/eventanalysis/dns_retention_workspace_test.go), and the [metadata owner inventory](#hc-normalized-metadata-ownership) cover shared sources/directions, projections, parser internals, refusal and terminal refunds. |
| DNS packet contributors and TCP messages | [Original graph](../../internal/pkg/dns/packet_graph.go) and [scope/framing owner](../../internal/pkg/dns/packet_scope.go) charge originals, attribution snapshots, message scopes, native pages and framing to the producer's shared allowance. [Packet tests](../../internal/pkg/dns/packet_processor_test.go), [scope tests](../../internal/pkg/dns/packet_scope_test.go) and [retained message tests](../../internal/pkg/dns/packet_message_scope_test.go) cover detached publication, physical siblings, refusal, cancellation and EOF. |
| TLS packet contributors and retained handshake parsing | [Packet stream](../../internal/pkg/tls/packet_stream.go) and [original graph](../../internal/pkg/tls/packet_graph.go) charge sources, native pages, copied framing, handshake work and detached originals under the existing shared owner. [Packet tests](../../internal/pkg/tls/packet_processor_test.go) cover all split positions, coalescing, identical retransmission, held providers, independent siblings and final release. |
| HTTP packet readers, application state and contributors | The correction above completes the dynamic reader population alongside [framing workspace](../../internal/pkg/http/hunter_reservation.go), [native pages](../../internal/pkg/http/hunter_workspace.go), and [original/selection graph](../../internal/pkg/http/hunter_ownership.go). [Workspace tests](../../internal/pkg/http/hunter_workspace_test.go), [publication tests](../../internal/pkg/http/hunter_publication_test.go) and [processor tests](../../internal/pkg/http/hunter_processor_test.go) retain original and callback ownership through refusal, cancellation and source finalization. |
| Mail readers, transactions and originals | [Reader connection claims](../../internal/pkg/email/reader_connection.go), [standalone shared owner](../../internal/pkg/email/reader_resource.go) and [hunter page owner](../../internal/pkg/email/page_retention_hunter.go) enclose queued, pumped, parser, preview, literal, control and detached contributor lifetimes. [Reader tests](../../internal/pkg/email/reader_resource_test.go) and the [mail-page inventory](#hc-mail-page-budget) cover cross-protocol/directional competition, parser refusal, callbacks, EOF and joined shutdown. |
| SIP workers, copied/replay input, parser metadata and contributors | [Shared SIP owner binding](../../internal/pkg/voip/sip_retention_hunter.go), [native/parser leases](../../internal/pkg/voip/sip_retention.go) and [drain ownership](../../internal/pkg/voip/tcp_drain_test.go) retain the configured producer-wide owner across factories/shards, both directions and final callbacks. [Retention tests](../../internal/pkg/voip/sip_retention_test.go) separate payload/metadata exhaustion, old/new growth, native pages, exact join and capacity retry. [SMS transfer evidence](#hc-normalized-metadata-ownership) covers future-input decisions without pinning the forwarding input allowance. |

Conflict comparison follows the same retained lifetimes rather than keeping
unbounded retransmission history. The [native assembler](../../internal/pkg/reassembly/tcpassembly.go)
checks queued pages first, then the stream's current application/reader/original
owner before Accept, trimming or delivery. A differing prefix rejects the entire
segment, including its unseen suffix, and fences the semantic generation before
retained references are discarded. Identical retransmissions do not duplicate
application bytes. Opposite directions use separate sequence spaces, including
SYN payload and wraparound. Released bytes supply no later authority or history.

[General application comparisons](../../internal/pkg/eventanalysis/tcp_retained_integrity_test.go),
[pending HTTP/TLS headers](../../internal/pkg/eventanalysis/tcp_pending_headers_test.go),
[SSH parser state](../../internal/pkg/eventanalysis/ssh_retained_integrity_test.go),
[tracked readers](../../internal/pkg/capture/tcpstream_ownership_test.go),
[HTTP parser/worker handoffs](../../internal/pkg/http/tcp_reader_ownership_test.go)
and [SIP retained workers](../../internal/pkg/voip/tcp_retained_test.go) verify
comparison after native release, exact consumed-prefix retirement, bounded range
replacement and handoff fencing. HTTP/mail original graphs additionally compare
contributors retained after reader consumption. Unrecoverable gaps stop the
affected interpretation; SIP's explicitly recoverable framing boundary discards
the incomplete prefix before rearming and cannot rearm a conflicting generation.
[General integrity tests](../../internal/pkg/eventanalysis/tcp_integrity_test.go)
and [SIP gap tests](../../internal/pkg/voip/tcp_stream_rearm_test.go) qualify that
distinction. Existing parser-error, cancellation, EOF, timeout and shutdown tests
check remaining claims and separate refusal/nonmatch/selected-product outcomes.
The independent packet/event delivery and final-loss counter requirements remain
outside this TCP ownership conclusion.


<a id="hc-signed-retained-compatibility"></a>

## Signed retained data, peer revisions and signing-key changes

Current signed-wire compatibility is now qualified end to end across the
supported revisions; this increment does not introduce another signing format.
Policy snapshots accept versions 1 and 2 with the established policy prefix and
the protocol version inside the signed payload. Capture media proofs retain the
v2 input; media update v1 supports ordinary rules only, without grants. Raw
custody receipts retain v1, with explicit retirement negotiation at 0/1. Unsupported
versions, different prefixes and ambiguous protected encodings fail closed.
Validation-only changes do not require a new signed schema or regenerated signed
artifact. The independent queue telemetry schema remains additive.

[Retained-policy and proof tests](../../internal/pkg/filterpolicy/retained_signature_compatibility_test.go)
exercise real policy State recovery for both policy versions and actual packet
spool restart with retained v2 media proofs. Renewing a currently valid policy
certificate with the same public key preserves the exact watermark, signature
and original bytes. A changed signing key refuses old artifacts without rewriting
them, and restoring compatible trust can still recover them. Historical proof
verification is distinct from current rule installation, authorization and expiry;
renewal cannot create new capture authority.

[Recovered raw signer tests](../../internal/pkg/hunter/packetforwarding/retained_signer_integration_test.go)
use real localhost mTLS, the production packetforwarding Stream and signed-wire
codec, a restarted sender spool and the actual bounded receiver custody store.
The fixture independently verifies negotiated TLS 1.3 and the verified transport
chain. A transport-trusted replacement receipt signer cannot advance sender
custody under the old receipt pin. Wrong keys, genuinely signed future receipt
versions, a different signed prefix, raw duplicate fields, future controls and
ordinary unsigned ACKs leave the exact recovered sender record intact. Deliberate
matching receipt-pin configuration permits a valid receipt for that unchanged
batch's destination, producer identity, sequence and digest; receiver retries
retain one exact record, and sender retirement survives restart. The fixture
uses the production stream/store boundaries; it is not an additional full
Hunter.Start or Processor RPC fault-injection scenario.

| Requirement | Current source and assertion evidence |
| --- | --- |
| Matching producers/verifiers and revision handling | [Frozen media-v1 peer and grant refusal](../../internal/pkg/hunter/media_rules_integration_test.go), [actual direct/central retirement negotiation](../../internal/pkg/processor/reliable_retirement_contract_test.go) and [signed-wire ingress](../../internal/pkg/signedwire/grpc_test.go) cover explicit supported acceptance and incompatible refusal on both roles. |
| Canonical input and authority identity | [Policy/media vectors](../../internal/pkg/filterpolicy/signature_vectors_test.go), [supported signing profiles](../../internal/pkg/filterpolicy/signature_profiles_test.go), [receipt vectors](../../internal/pkg/packetreceipt/signature_vectors_test.go), and the verifiers preserve their established prefix/version, pinned signer, authority/domain/owner/revision, destination, digest and sequence contracts. |
| Durable commit and uncertainty | [Sender checkpoint outcomes](../../internal/pkg/packetspool/ack_outcome_test.go) and [receiver publication failures](../../internal/pkg/packetreceipt/storage_test.go) retain actual committed/uncommitted/uncertain authority. The new network fixture does not replace these fault tests or treat ordinary transport ACKs as durable receipts. |
| Malformed control atomicity | [Raw whole-control checks](../../internal/pkg/hunter/packetforwarding/controls_test.go), [restart atomicity](../../internal/pkg/hunter/packetforwarding/control_atomicity_test.go), [bounded wire validation](../../internal/pkg/signedwire/validate_test.go) and the new mTLS negatives refuse mutation before protected control acceptance. |
| Restart and signing trust | The two new suites above distinguish policy-certificate renewal, changed signing keys and explicit receipt-pin replacement; [retained signed-envelope recovery](../../internal/pkg/packetreceipt/signed_envelope_recovery_test.go) and [retirement compatibility](../../internal/pkg/packetreceipt/retirement_compatibility_test.go) preserve stored artifacts and downgrade refusal. |
| Transport security | [Reliable profile checks](../../internal/pkg/hunter/packetforwarding/config_test.go), the existing hunter/processor TLS tests and the new independently verified TLS 1.3 handshake preserve verified reliable transport. Ordinary-only media fallback reuses that connection; encoding mismatch cannot select plaintext, skipped verification, unsigned custody or best effort. |

The [operator contract](../SECURITY.md#retained-signing-authorities) and all manual
languages now distinguish the trust domains and explicitly state that no automatic
dual-key rollover, re-signing, truncation, rollback utility or authority migration
exists. Preserve compatible trust and complete retained stores, drain them with
a compatible configuration, or retain/quarantine before replacing that authority.
Storage-encryption key rotation is independent. This qualification exercises wire
revision fixtures and current production implementations, not historical executable
releases or cross-language implementations.


<a id="hc-actual-blocked-shutdown-operations"></a>

## Actual blocked capture reads and spool commits

[Configured capture-read shutdown tests](../../internal/pkg/hunter/shutdown_capture_read_integration_test.go)
now enter the default configured reliable hunter run and actual libpcap
ReadPacketData. A PCAP FIFO holds pcap_next_ex waiting for another record; the
fixture verifies that actual runtime stack rather than substituting a capture
reader. An ordinary empty PCAP supplies initial policy readiness before the
supported capture restart activates the FIFO. The same authenticated registration,
producer identity and actual custody route remain in use. Releasing before the
drain deadline joins cleanly. Passing the total deadline returns an explicitly
unjoined owner while RunDone, cleanup and exclusive spool ownership remain held.
After the FIFO is released, a real late valid record cannot advance recovered
custody beyond the earlier exact sequence/receipt boundary.

[Configured spool-commit shutdown tests](../../internal/pkg/hunter/shutdown_spool_commit_integration_test.go)
exercise the default reliable producer's actual Enqueue: securestore first
commits the immutable batch file, then the actual manifest Replace dependency is
held. [The per-instance filesystem wrapper](../../internal/pkg/packetspool/file_operations.go)
is a trusted internal Go dependency seam under the existing spool lock; no CLI
option, default backend, durable format or authority behavior changes. The
constructor's same Spool object and destination callbacks remain bound throughout.
Releasing before drain executes the real Replace and settles the accepted
originals. Releasing after total cannot permit early close, late send or invented
custody: actual join and reopen retain the exact committed first batch with its
original identity, sequence, bytes and timestamp, pending without a receipt.
[Wrapper tests](../../internal/pkg/packetspool/file_operations_test.go) verify
atomic refused setup, nil/typed-nil rejection and retained exclusive ownership.
The fixture holds a real commit dependency; it does not claim a physical-device
fsync failure experiment.

Together with [existing actual parser, send, receive and heartbeat barriers](#hc-joined-shutdown-implementation),
these tests complete the blocked-operation verification inventory. Both new
paths include clean-before-drain and unjoined-after-total controls using the
existing injected coordinator clock, followed by actual owner join and recovery
assertions. A deadline result never authorizes concurrent store cleanup.


<a id="hc-complete-packet-queue-holdings"></a>

## Producer staging, sender and consumer holdings

Packet queue observations now cover the actual collector and sender references
in addition to capture lanes, input reservations, the shared forwarding pool and
the persistent batch channel. [A fixed-role registry](../../internal/pkg/packetqueuetelemetry/holdings.go)
contains only scalar contributions and no payload pointers or callbacks. Actual
owner tokens register, replace and retire their own contributions under one
short diagnostic lock. Registry epochs identify role aggregates across current,
candidate and retiring owners, without resampling mutable connection pointers
or taking producer locks from an in-lock batch sampler. Checked arithmetic can
make a diagnostic role unavailable; it never changes admission or custody.

| Role | Actual ownership boundary and regression evidence |
| --- | --- |
| Producer staging | [Forwarding collector](../../internal/pkg/hunter/forwarding/manager.go) observes its partial slice plus detached batches through selection-release callbacks, synchronous sinks, memory/disk admission and retiring cleanup. [Native publication](../../internal/pkg/processor/source/local.go) retains detached observations while a finite batch waits for channel admission or returned refusal cleanup. [Forwarding collector barriers](../../internal/pkg/hunter/forwarding/staging_retirement_test.go) and [native barriers](../../internal/pkg/processor/source/holdings_test.go) prove that a blocked sink, selected/filtered release, close or full finite channel cannot publish a false zero while references remain. |
| Dequeued sender | The sole actual best-effort sender publishes pending memory/disk batches through final-selection trimming and blocked RPC return. Its token survives early cancellation and retires after the sender's pending reference is released. [Sender tests](../../internal/pkg/hunter/forwarding/holdings_test.go) use actual queue/dequeue/send barriers. |
| Reliable replay pending | [The production reliable stream](../../internal/pkg/hunter/packetforwarding/client.go) observes its decoded local pending batch, including while actual Send blocks after an ACK has arrived. [Reliable owner tests](../../internal/pkg/hunter/packetforwarding/holdings_test.go) keep that population distinct from receipt verification and exact replay byte credit. |
| Receipt verification | The same stream's existing mutex encloses its expected clone and observed contribution. A verified receipt releases it independently of a still-running send. Post-worker [transport retirement](../../internal/pkg/hunter/packetforwarding/replay_credit.go) retires final observations only after send/control joins. |
| Native consumer | [PacketBatch lifecycle](../../internal/pkg/processor/source/source.go) begins the actual consumer observation at RunBeforeProcess and retains it through RunAfterProcess callbacks. A short separate lifecycle mutex and idempotent finish preserve it across concurrent payload release and callback completion; no diagnostic lock spans a consumer or release callback. Native blocked-consumer tests cover this boundary. |

Capacities come from actual allocated slices or actual one-batch holdings;
unknown bounds remain absent. Active owner counts and available capacities are
checked aggregates of contributing instances. Explicit zero is measured zero,
including an allocated empty owner. Counts describe held packet references and
batch holdings: copies can overlap within and between roles, so they are not
unique original-packet counts, losses or byte totals. The existing forwarding
reservation remains the deduplicated backing, replay-credit and metadata
allowance authority; independent input/SIP/parser budgets cannot be added to it.

The additive version-2 fields use optional `holdings_available` to distinguish
implemented-empty from unavailable/older reports. [Projection and render tests](../../internal/pkg/packetqueuetelemetry/holdings_test.go)
preserve missing versus zero capacities, checked aggregate overflow, detached
clones and constructor lifetimes. Nil, duplicate, unknown-role or over-bound
lists make only this section unavailable without discarding existing queue
owners; version 1 and unsupported versions cannot acquire new interpreted role
semantics. Current and future known-field copies remain detached diagnostic
projections, independently from retained signed originals.

[Actual mTLS status/topology tests](../../internal/pkg/processor/packet_queue_telemetry_test.go)
carry different older sealed-batch and newer heartbeat role snapshots through
processor status, topology and compact/pretty JSON. Missing batch statistics
preserve the prior report; explicit absent queue content clears it. [Native source/virtual-hunter tests](../../internal/pkg/processor/packet_holdings_test.go)
and remote Nodes/Statistics tests preserve source scope,
epochs, unavailability and detached values. [Exact older-descriptor receipt tests](../../internal/pkg/packetreceipt/packet_holdings_compatibility_test.go)
retain unknown nested role fields and their original deterministic signed bytes;
retrofitting observations into a signed artifact is refused. These tests do not
claim execution of an older released binary. Telemetry never changes selection,
health, rates, flow control, custody or durable formats.


## Qualification of TCP retention, blocked shutdown, signed replay and queue holdings

The four follow-ups above close fourteen existing plan requirements: five TCP accounting/overlap/terminal-path checks, actual blocked-operation shutdown verification, seven signed compatibility requirements and complete owner-sourced queue occupancy/capacity publication. Checklist accounting is 381 checked and 72 unchecked items. Independent configuration, loss-counter and remaining qualification requirements stay open. No new checkbox, dependency, configured default, operational cap or performance acceptance target is introduced. Signing inputs, durable formats and delivery authority remain unchanged; packet queue diagnostics use additive version-qualified fields.

Full `make test` passes all-tag packages and every dedicated LI package. Complete affected ordinary and LI race suites pass, supplemented by repeated focused ownership, blocked-shutdown, signing and queue tests. A parallel full-suite attempt encountered a localhost integration-test port collision; the isolated rerun passes unchanged source. Supported non-CUDA role builds, test-package compilation, vet partitions and LI implementation exclusion pass. CUDA link builds are not part of this qualification. Manual validation passes all 47 checks with all 6,745 current messages translated in German and Catalan; all three editions build, and changed rendered guidance is checked. The existing gettext/mdBook version warning remains nonfatal. All 42 final Go source hashes and the queue schema remain unchanged through final checks, using committed-schema overlays for unrelated API drafts.


<a id="hc-offline-reader-terminal-qualification"></a>

## Complete offline reader refusal and terminal cleanup inventory

The current source-order runner owns one opened input at a time, preflights every header/filter before activation, validates opened and named file identity before and after each read, and joins its consumer after closing input. A later malformed record or changed input ends the unread tail without cancelling already handed-off records. [Runner implementation](../../internal/pkg/capture/offline_source.go), [input guard](../../internal/pkg/capture/offline_identity.go), [source-order tests](../../internal/pkg/capture/offline_source_integration_test.go) and [accepted-prefix drain tests](../../internal/pkg/capture/offline_source_drain_test.go) establish these boundaries; metadata guards do not claim a cryptographic snapshot against same-object writes that restore metadata.

| Reader requirement | Current implementation and executed-test scope |
| --- | --- |
| Truncated, corrupt and oversized records | [Classic framing](../../internal/pkg/capture/offline_pcap.go) validates timestamp fractions and lengths before allocation. [PCAPNG framing](../../internal/pkg/capture/offline_ng.go) checks block size/alignment/trailers, section extent, interface references, snaplen and timestamp arithmetic. [Timestamp tests](../../internal/pkg/capture/offline_timestamp_validation_test.go), [finite-section tests](../../internal/pkg/capture/offline_section_bounds_test.go) and [reader-format tests](../../internal/pkg/capture/offline_reader_format_test.go) preserve prior locations/records on refusal. |
| Compressed inputs | [GZIP tests](../../internal/pkg/capture/offline_gzip_test.go) exercise PCAP and PCAPNG, concatenated members including empty final members, checksum/size/truncated trailers, trailing garbage, accepted streaming prefixes and no partial indexed replay base. [Nested-compression refusal](../../internal/pkg/capture/offline_backings_test.go) is qualified separately before backing publication. |
| Every configured reader limit | [Reader-limit implementation](../../internal/pkg/capture/offline_reader_limits.go) validates all six limits and allocation arithmetic before ownership. [Actual reader/runner tests](../../internal/pkg/capture/offline_reader_limits_test.go) cover packet bytes, record bytes, shared reader workspace, argument count, interface descriptors and temporary-storage ledger compatibility, refusal without sibling eviction, replacement sections and released capacity. [Aggregate interface tests](../../internal/pkg/capture/offline_interface_budget_test.go) fill the actual shared descriptor budget, refuse the next owner and recover capacity after EOF/close. [Indexed inflation tests](../../internal/pkg/capture/offline_gzip_test.go) refuse existing disk-budget exhaustion and leave no retained preparation; streaming input creates no temporary files. |
| Changing inputs and unsupported sorting | [Input-guard tests](../../internal/pkg/capture/offline_identity_test.go) cover replacement, truncation, stat/open races and late EOF changes. [Actual reliable hunter input mutation](../../internal/pkg/hunter/offline_identity_integration_test.go) and [event mutation](../../internal/pkg/hunter/offline_events_integration_test.go) retain accepted originals/events and return the source fault. [Shared finite-option validation](../../internal/pkg/cmdutil/offline_source.go), [hunter command tests](../../cmd/hunt/offline_options_test.go) and [tap command tests](../../cmd/tap/offline_options_test.go) reject timestamp sorting before capture/debug/store work rather than silently reorder inputs. |
| Failed cleanup | [Reachable cleanup ownership](../../internal/pkg/capture/offline_cleanup.go) keeps a failed closer and its reservations attached to the returned error. [Cleanup tests](../../internal/pkg/capture/offline_cleanup_test.go) cover constructor failure, EOF, malformed input, cancellation, multiple cursors, sorted/locator storage, repeated wrappers and concurrent retries. [Actual backing removal failures](../../internal/pkg/offline/backing_test.go) and [storage cleanup failures](../../internal/pkg/offline/storage_test.go) retain temporary-file quotas until successful removal. A failed close retains ownership until a successful retry; reading completion never erases the original fault or pretends resources were released. |

The actual [hunter capture-generation owner](../../internal/pkg/hunter/capture/offline_cleanup_test.go) and [native source owner](../../internal/pkg/processor/source/offline_cleanup_test.go) retain failed cleanup across completion and repeated Stop, and retry only after their capture/native workers join. Their existing [reliable packet run](../../internal/pkg/hunter/offline_lifecycle_integration_test.go), [event run](../../internal/pkg/hunter/offline_events_integration_test.go) and [native source integration](../../internal/pkg/processor/source/offline_integration_test.go) verify explicit final source failure after accepted-prefix drain, including final partial batches, EOF injection and receipts. No task-owned temporary-file or reader reservation is silently abandoned on a failed cleanup path.

This inventory supports the existing reader-refusal verification and terminal reader-cleanup requirements. It does not complete external offline-provenance negotiation, every protocol/pass clock-reset requirement or the full cross-profile replay matrix. Those remain separately unchecked. No source code, reader default, storage format, delivery authority or acceptance target is changed by this audit.


<a id="hc-best-effort-handoff-diagnostics"></a>

## Successful best-effort handoff and safe unsigned statistics

The legacy forwarded total retains three profile-dependent populations: successful best-effort Send, newly committed reliable ACK products, and native tap batching. It cannot establish one common completion stage. The [source collector](../../internal/pkg/hunter/stats/best_effort_handoff.go) now exposes optional `best_effort_handed_off_packet_products`, qualified only when an actual best-effort sender is composed. The [sole sender](../../internal/pkg/hunter/forwarding/manager.go) records exactly the whole-message product count after Send returns success, paired with the existing forwarded increment under the source snapshot barrier. Encoding refusal, queued revalidation, cancellation before send and failed Send add no successful handoff. Repeated successful sends may count the same original again; the count proves local transport handoff rather than remote acceptance or custody.

[Source lifetime and concurrent snapshot tests](../../internal/pkg/hunter/stats/best_effort_handoff_test.go) preserve route replacement, detached optional values, measured zero and sticky saturation; [actual sender barriers](../../internal/pkg/hunter/forwarding/best_effort_handoff_test.go) distinguish blocked Send from success and failure. Reliable-only and native sources leave the new field absent. Existing reliable committed-ACK counters remain the independent custody observation.

The additive management field 59 and batch-statistics field 27 carry the diagnostic through detached owner projections. [Actual collector, authenticated processor status/topology and JSON tests](../../internal/pkg/processor/best_effort_handoff_telemetry_test.go), [historical batch versus current heartbeat ingress](../../internal/pkg/processor/packet_batch_reports_integration_test.go), [remote mapping](../../internal/pkg/remotecapture/best_effort_handoff_test.go), [status JSON](../../internal/pkg/statusclient/best_effort_handoff_test.go) and [TUI projections](../../internal/pkg/tui/best_effort_handoff_test.go) preserve source epochs, availability, saved batch values and clearing semantics. [Older receipt-descriptor tests](../../internal/pkg/packetreceipt/best_effort_handoff_compatibility_test.go) preserve exact signed bytes with unknown field 27 and refuse retrofitting it. [Older management-descriptor tests](../../internal/pkg/processorcount/best_effort_handoff_compatibility_test.go) retain unknown field 59 without inventing a reported zero.

The same statistics consumer had unchecked sums and signed conversions for SIP demotions, capture/legacy drops, queue slots, processor packet summaries and fleet resource samples. [Checked distributed aggregation](../../internal/pkg/tui/components/statistics.go) and [unsigned rendering](../../internal/pkg/tui/components/statistics_drop_availability.go) preserve representable values above MaxInt64 and mark an overflowing aggregate unavailable. Independent values keep their own availability; an unavailable arithmetic result cannot produce a memory ratio or reset a source counter. [Boundary and rendering regressions](../../internal/pkg/tui/components/best_effort_handoff_test.go) exercise source, summary and fleet observations near MaxUint64. No new health, rate, resource-limit or flow-control decision uses this diagnostic.

This fixes concrete completion-stage and consumer-arithmetic gaps. The encompassing stage/reason, cumulative-counter, snapshot and safe-diagnostic requirements remain unchecked until their complete remaining scope is proven; no narrower checkbox is added.


<a id="hc-complete-event-destination-contract"></a>

## Event destination identity, persisted access and unambiguous recovery

A complete event destination audit found the runtime binding and access-state contracts implemented, plus an ambiguity in metadata recovery that required correction. [Hunter session-policy construction](../../internal/pkg/hunter/hunter.go) binds version 2 to the logical destination and pinned SPKI alongside source/session identity, delivery profile, semantic revision, headers and analysis fingerprint. [Spool recovery/transition validation](../../internal/pkg/hunter/eventspool/destination.go) rejects rebinding before journal repair, compaction or orphan collection; [journal resolution](../../internal/pkg/hunter/eventspool/storage.go) preserves the immutable complete policy. Destination-less legacy backlog cannot acquire a destination from the current endpoint or configuration. Changing an endpoint with the same authenticated destination does not relabel retained identities or records.

[Event forwarding](../../internal/pkg/hunter/eventforwarding/client.go) verifies the [logical destination and TLS peer](../../internal/pkg/eventdest/binding.go) before Open, policy acceptance, payload admission or ACK processing. The [processor event stream](../../internal/pkg/processor/event_ingress.go) and [receiver destination owner](../../internal/pkg/processor/event_destination.go) bind WAL/checkpoint/header/sidecar recovery to the receiver's logical identity. Immutable event IDs, source/session/capture epochs, sequence frontiers, offered history, original wire bytes and loss carriers survive retries and restart. A separate authenticated loss-report RPC cannot retire ordered event custody or manufacture an ACK.

[Persisted event access](../../internal/pkg/hunter/eventspool/destination_access.go) retains enabled/blocked mode, bounded reason and fresh generation. Explicit enable requires a real accepted Open authenticated for the same immutable policy and saved access generation; stale, omitted or unrelated successful operations cannot clear a block. [Hunter access ownership](../../internal/pkg/hunter/event_destination_access.go), the [shared processor/tap event router](../../internal/pkg/processor/upstream/event_router.go) and its [root destination owner](../../internal/pkg/processor/upstream/destination_owner.go) fence failed blocks, preserve blocked state across child retirement/restart and retain loss/receipt handling without admitting new payload. Only authenticated Unauthenticated/PermissionDenied errors on that verified stream establish revocation; network, pre-header, TLS/pin/destination mismatch, malformed control, local callback and independent-RPC failures remain separate.

Existing source and integration evidence covers the full contract:

| Boundary | Assertion evidence |
| --- | --- |
| Complete policy equality and restart | [Spool destination/access tests](../../internal/pkg/hunter/eventspool/destination_access_test.go) independently mutate immutable policy fields, preserve disk bytes on refused enable, retain blocks and protect generation compare-and-swap. |
| Authentication before authority | [Unverified destination tests](../../internal/pkg/hunter/eventforwarding/destination_test.go), [authenticated rejection tests](../../internal/pkg/hunter/eventforwarding/authenticated_rejection_test.go) and [upstream destination tests](../../internal/pkg/processor/upstream/event_destination_test.go) distinguish actual trusted Open/Send/Recv from invalid or unrelated failures. |
| Actual hunter failover and restart | [Authenticated event failover](../../internal/pkg/hunter/event_destination_failover_integration_test.go) preserves original event identity, physical capture epoch, immutable policy, bytes and cumulative counters through a blocked backup and restart, then enables only the explicitly authenticated target. |
| Shared processor/tap route lifecycle | [Actual upstream failover](../../internal/pkg/processor/upstream/destination_lifecycle_integration_test.go), [destination intent](../../internal/pkg/processor/upstream/destination_intent_integration_test.go) and [root owner recovery](../../internal/pkg/processor/upstream/destination_owner_integration_test.go) cover retained originals/frontiers, new sessions, stale enable, sibling fencing, blocked loss-only receipt and explicit same-binding recovery. |
| Receiver identity | [Receiver destination recovery](../../internal/pkg/processor/event_destination_recovery_test.go) prevents changing the logical receiver beneath existing WAL/custody state. |

The new [actual-store ambiguity regressions](../../internal/pkg/hunter/eventspool/destination_metadata_ambiguity_test.go) reproduced enabled recovery from a saved block using duplicate nested mode/reason or access fields, case aliases and CRC-valid journal transactions. Duplicate policy destination fields could also select a new binding in version 2. [Metadata decoding](../../internal/pkg/hunter/eventspool/destination.go) now rejects duplicate semantic JSON names recursively before choosing a storage version, including escaped and Unicode simple-fold aliases. Both observational preflight and actual Open refuse without changing checkpoints, journals or orphan sentinels. The syntax-only scan uses json.Number so an ignored unique legacy extension with a large valid exponent remains compatible. Valid versions 1/2/3, original record bytes, formats and authority rules are unchanged.

This evidence completes the existing authenticated event destination binding and persisted enabled/blocked access requirements. It does not establish completion of every remaining phase-8 migration or global durability invariant.


<a id="hc-strict-rtp-admission-preflight"></a>

## Strict complete VoIP admission candidate before setup

The shared RTP admission reader previously used weak mapstructure decoding: a string boolean such as `"1"` could enable admission, a fractional capacity could truncate, and a sampling count above uint32 could narrow. The [shared reader](../../internal/pkg/cmdutil/media_admission.go) now resolves all eighteen scalar leaves strictly alongside the existing typed interface-domain reader. Booleans accept native bool or complete case-insensitive true/false text; mode and failure policy retain their exact existing enum strings. Ten capacity/byte/batch counts require positive native integers or unsigned decimal text within the platform int range. Sampling requires 1 through MaxUint32, with decimal CLI spelling rather than hexadecimal or octal reinterpretation. Four durations preserve positive native integer nanoseconds/time.Duration or representable duration strings, rejecting fractions in native numeric input, overflow and nonzero sub-nanosecond truncation. Defaults, unknown-leaf compatibility and existing environment names are unchanged.

Selected nulls and scalar/object shape errors cannot disappear beneath bound defaults. Changed flags retain per-leaf precedence, including explicit false over an invalid lower-priority leaf. [Strict reader tests](../../internal/pkg/cmdutil/media_admission_strict_test.go) exercise every leaf, native types, decimal spelling, uint32/native-width boundaries, duration precision, parent shapes, lower-priority overrides and detached interface domains. The previous weak reader fails the new coercion/narrowing assertions; the corrected reader passes them without adding a new resource cap.

[Pure session validation](../../internal/pkg/capture/admissionintegration/config.go) extracts existing enabled-session representation checks ahead of metadata/backend ownership: Linux support, endpoint/map capacity, evidence/ring capacity and domain representation. [Boundary tests](../../internal/pkg/capture/admissionintegration/config_test.go) preserve the actual existing enabled bounds and dormant full-width userspace compatibility. The [Linux session](../../internal/pkg/capture/admissionintegration/session_linux.go) reuses that same validation instead of allocating before a later representation error. Disabled admission still type/range-validates supplied settings and never becomes enabled through mode/policy alone.

Actual [hunter preflight](../../cmd/hunt/media_admission_config.go) and [tap preflight](../../cmd/tap/media_admission_config.go) prepare a one-shot command-context candidate before debug listeners, stores or optional kernel setup. Runtime consumes the same validated values with a detached domain map; it does not weakly reread mutable Viper data. [Hunter command tests](../../cmd/hunt/media_admission_config_test.go) and [tap command tests](../../cmd/tap/media_admission_config_test.go) cover pre-debug refusal, explicit false, failed retry, candidate consumption, post-preflight configuration mutation and independent domain-map ownership. Direct runtime callers use the same pure resolver when no command candidate exists.

This corrects the complete RTP admission family in the two applicable VoIP profiles. The broad phase-1 configuration, environment, effective-diagnostic and every-setting qualification requirements remain open; no narrower checkbox is added. No live capture privilege, dependency upgrade, configured default, storage/wire format or new operational limit is introduced.


## Qualification of destination recovery, admission and handoff diagnostics

The event destination and offline reader audits complete four existing requirements. Checklist accounting is 385 checked and 68 unchecked items. Strict admission and successful handoff diagnostics fix concrete additional gaps without adding narrower checklist items; their encompassing configuration and telemetry requirements remain open.

Final qualification passes the full `make test` entrypoint, including all-tag packages and every dedicated LI package. Complete affected ordinary and LI race coverage passes; two timing-sensitive ordinary processor/native tests failed during parallel qualification and their complete packages pass sequentially on unchanged source. Full command-package race checks pass once per profile; repeating those full packages in one process exposed shared Viper fixture state, so the new admission regressions are repeated three times separately in both profiles. Focused destination, handoff and offline owner/lifecycle suites also pass repeated ordinary and LI race runs. Supported non-CUDA role builds, test-package compilation, vet partitions and LI implementation exclusion pass; CUDA link builds are not qualified here. Manual validation passes all 47 checks with all 6,748 current messages translated in German and Catalan; all three editions build, and changed rendered guidance is checked. The existing gettext/mdBook version warning remains nonfatal. All 50 changed Go sources and both changed schemas remain unchanged through final checks, using committed-schema overlays for unrelated API drafts.

<a id="hc-strict-sms-preflight"></a>

## Complete SMS configuration before setup

The [shared SMS reader](../../internal/pkg/smsconfig/config.go) now strictly resolves all eight existing settings. Five count limits accept positive native integers or unsigned decimal text within the platform integer range; integral floats, signed text, booleans, nulls and overflow no longer coerce. The existing 255-segment maximum remains. Lifetime accepts positive duration text or an explicitly typed native duration, preserving its existing units rather than treating YAML integers as duration nanoseconds. Keywords accept a native string list or one CSV record. Paths and list elements require strings, matcher input must be valid UTF-8, and malformed parent shapes cannot disappear beneath defaults. Unknown keys retain their existing compatibility behavior.

[Shared regressions](../../internal/pkg/smsconfig/strict_config_test.go) cover every setting, native and YAML representations, null/shape handling, precedence, unsigned decimal spelling, duration types, Unicode and file failures. The prior implementation fails the new native integral-float assertion. [Hunter candidates](../../cmd/hunt/sms_config.go) and [tap candidates](../../cmd/tap/sms_config.go) validate before debug listeners, stores or capture setup, including supplied limits with no active keywords. Their command regressions verify refusal, retry cleanup, explicit empty overrides, consumed candidates and independence from later Viper/file mutation. Files are read once and the validated keyword data is owned by the candidate. Existing Viper per-leaf selection and empty-environment handling remain unchanged; an empty environment value is not newly promised as a clearing operation.

Complete affected packages pass normal tests and ordinary/LI race checks once per profile; new SMS regressions pass three race runs per profile. The English manual addition is translated in German and Catalan; all 47 manual checks pass, 6,749 current messages are translated in both catalogs and all three editions build. This completes the SMS setting family, while broader phase-1 configuration and effective-diagnostic requirements remain open. No narrower checklist item, default, dependency or resource limit is added.

<a id="hc-complete-policy-publication"></a>

## Complete policy candidate and publication audit

The existing implementation covers the three open candidate/composition/publication requirements without a further runtime rewrite:

| Boundary | Current implementation and regression evidence |
| --- | --- |
| Capture versus application selection | [Capture composition](../../internal/pkg/hunter/capture/bpf_composition_test.go) preserves local restrictions, ordered remote alternatives and transport exclusions. [Real libpcap equivalence](../../internal/pkg/hunter/capture/policy_equivalence_test.go) checks framing and VLAN branch order. [Application selection](../../internal/pkg/hunter/application_policy_test.go) defaults to deny and gives BPF no application identity. |
| Whole candidate before publication | [Filtering preparation](../../internal/pkg/hunter/filtering/capture_preflight_test.go) checks complete initial, incremental, signed, cached and granted candidates. [Real source framing](../../internal/pkg/hunter/bpf_policy_preflight_integration_test.go) refuses an incompatible file before publishing application selectors. [Detached application preparation](../../internal/pkg/hunter/prepared_application_policy_test.go) preserves old matcher/proof lifetimes on a bad later rule, stale commit, accelerator or admission-participant failure. |
| Retained work and initial state | [Raw draining](../../internal/pkg/hunter/raw_policy_drain_test.go), [initial boundaries](../../internal/pkg/hunter/initial_policy_boundary_test.go) and [initial event boundaries](../../internal/pkg/hunter/initial_event_policy_test.go) join existing consumers rather than discard their owned work. Sole initial output can be discarded only before a consumer exists. |
| Capture installation outcome | [Real installation and retry](../../internal/pkg/hunter/capture_publication_integration_test.go), [AF publication](../../internal/pkg/hunter/policy_publication_integration_test.go) and [authority deadlines](../../internal/pkg/hunter/filtering/publication_deadline_test.go) distinguish rejected candidates from committed-but-pending installation. A failure after publication leaves capture fenced and reports pending; retry does not recreate old selecting lifetimes or pretend to roll back only one matcher. |
| Shared tap behavior | [Transactional media selection](../../internal/pkg/mediaadmission/selector_policy_test.go) restores the prior desired state on later-domain failure and reports restoration failure. [Local source publication](../../internal/pkg/processor/source/native_processor_test.go) and [initial source configuration](../../internal/pkg/processor/source/initial_policy_config_test.go) preflight, join old native work and preserve prior configuration on rejection. |

Complete filtering, hunter filtering/capture, media-admission and admission-integration packages pass three ordinary and LI race runs. Focused actual hunter and native-source preparation/publication/installation tests also pass three ordinary and LI race runs. These checks complete the existing BPF composition, whole-candidate publication and second-rule/BPF/installation failure requirements. Separate queued-selection, protocol reconstruction, attribution and global invariants remain open.

<a id="hc-external-offline-provenance"></a>

## External file provenance, replay ownership and export follow-through

The current working implementation adds an independent file-provenance version to hunter/processor registration, reliable stream readiness and packet subscriptions. Packet-view negotiation alone still refuses file facts. Reliable senders prepare checkpoint version 3 before emitting file records; receiving custody prepares version 2 before readiness. Preparation preserves immutable destination/session binding and existing signatures, and the existing uncertainty/downgrade fences remain. Legacy records in a prepared store retain their ordinary interpretation. Actual sidecars are historical regardless of a claimed current-capture flag or reconnect sequence freshness.

[Sender regressions](../../internal/pkg/hunter/packetforwarding/offline_provenance_test.go), [registration checks](../../internal/pkg/hunter/connection/offline_provenance_test.go), [actual retention](../../internal/pkg/hunter/offline_retention_test.go) and [combined representation validation](../../internal/pkg/packetwire/offline_negotiation_test.go) cover independent offers, missing/future selections, atomic readiness refusal, preparation before transport, unchanged retained bytes across refusal/reopen and exact wide physical timestamps. The receiver's [mTLS custody and relay tests](../../internal/pkg/processor/offline_transport_test.go) exercise exact facts through reconnect, compatible subscribers, explicit legacy refusal, original call isolation, signed receipts and joined retirement. Their earlier host executions passed on the recorded receiver snapshot. Subsequent malformed-control and LI isolation corrections require the remaining host qualification below; those earlier results are not presented as a final full-suite pass.

[Owner-aware analysis](../../internal/pkg/eventanalysis/prepared_sessions.go) keeps one runtime and one set of shared protocol trackers, assemblers and limits. Opaque local clock tokens distinguish authenticated transport owners and nested physical passes. Descriptor reservations consume an existing analysis metadata allowance before binding; failed whole-batch preparation rolls back only new descriptors. Scoped EOF closes only its own protocol state and releases clocks after actual retirement. Native Live/Replay identity prefixes remain unchanged. [Runtime regressions](../../internal/pkg/eventanalysis/prepared_sessions_test.go), tracker clock tests and the existing complete runtime/trackers pass repeated ordinary and LI race checks on their unchanged source snapshot. RADIUS retains its native two-domain gate and separate bounded replay-owner API.

[Closed control regressions](../../internal/pkg/processor/offline_control_shape_test.go) and [relay tests](../../internal/pkg/processor/upstream/offline_control_shape_test.go) reproduce wrong-wire negotiation shadows through actual protobuf decoding and reject unknown operation/control fields before readiness, mutation or forwarding. The same established-operation refusal belongs to [pure ingress validation](../../internal/pkg/packetreceipt/ingress_validation_test.go) and durable custody. Focused ordinary and LI race checks pass. This changes closed control validation, not the signed packet/receipt bytes or retained batch representation.

[Historical LI regressions](../../internal/pkg/processor/offline_li_logical_test.go) distinguish imported files from native first passes. Imported observations use lookup-only logical correlation; protocol completion, timeout and EOF cannot refresh or terminalize shared live logical evidence. Native first-pass learning and later-pass nonrenewal remain independent. Sandbox-compatible production-dispatch and finalization regressions pass with the race detector. The retained-record publication/deadline integration compiles but its securestore fixture cannot initialize in the current sandbox. The [actual LI reorder retirement integration](../../internal/pkg/processor/offline_li_retirement_test.go) also compiles normally and with the race detector; it holds a real deferred LI consumer while testing sibling progress and signed retirement, and remains execution-unqualified for the same fixture constraint.

[Remote subscriptions](../../internal/pkg/remotecapture/offline_subscription_test.go) preserve exact file facts without advancing the legacy live call/SMS clock. Display facts retain physical source/context, explicit missing-time and original/representative representation separately from analysis time and transport identity. [Physical PCAP writers](../../internal/pkg/pcap/file_record_test.go) and [resident save paths](../../internal/pkg/tui/file_packet_export_test.go) preserve original captured/wire lengths and known NULL framing, reject unrepresentable physical records before losing provenance, and preserve accepted streaming prefixes on later refusal. [HTTP/mail presentation ownership](../../internal/pkg/tui/components/file_protocol_owner_test.go) separates source sessions, file arguments, sections and interfaces from live state. [Recipe-aware fallback](../../internal/pkg/tui/background_file_packet_test.go) analyzes the effective view while retaining original bytes and per-packet framing. Optional serialized file recipes also preserve reconstruction facts in the existing sniff JSON path.

Current execution limitations are environmental, not waived correctness requirements. The sandbox maps root/temporary ancestors to an unexpected filesystem owner, so securestore correctly refuses protected test stores; local socket binds are also denied. Full custody/LI network execution and the complete required test entrypoint must run in the authorized host environment before this increment is treated as fully qualified. Supported non-CUDA role builds, test-package compilation, vet partitions and LI implementation exclusion have passed an initial check; final source qualification and commit remain pending. No broad offline checklist row is marked complete from these partial checks.

The [final verification record](hunter-offline-verification.json) preserves hashes for all 105 changed Go/schema inputs, exact check scopes and outstanding work. Final non-CUDA build/test-compilation/vet partitions and LI implementation exclusion pass on that unchanged snapshot. Affected ordinary display/export checks pass with only the two documented controlled-SSH listener exclusions; focused export, mark, fallback and joined streaming-owner checks pass three race runs. Current tracker packages pass race checks, and the complete shared runtime passes ordinary and LI race checks with its denied controlled-SSH fixtures excluded explicitly. All 47 manual checks pass; all 6,751 current messages are translated in German and Catalan and all three editions build. The existing mdBook/Gettext version notice remains nonfatal.

Git staging was attempted only after formatting and snapshot verification. It failed creating `.git/index.lock` because `.git` is mounted read-only; no files were staged or committed. The implementation, documentation and plan remain in the worktree. Host-only checks and commit are required follow-through, not waived gates, and this update leaves the broad checklist rows open.

## Queue refusal snapshots and failed packet setup

The forwarding owner now records final queue refusals and their inclusion in
the legacy drop total under a single source snapshot barrier. A full memory
queue could previously produce a heartbeat with one legacy drop and zero queue
refusals for that same product. The concurrent regression reproduces that
sequence on the prior source and passes with the paired update. Memory and disk
refusal checks compare batch and heartbeat counts, including a successful spill
that reports no refusal. Older split collectors still record both counters.
Collectors without a stage recorder keep queue refusal availability unknown.
[Forwarding regressions](../../internal/pkg/hunter/forwarding/queue_refusals_test.go).

The checked packet-pass setup regression covers an attachment failure, a
rejected readiness probe and a failed forwarding factory with a disk spill.
No rejected route sends a packet payload. The succeeding route retains the
shared memory batch, receives PAUSE at readiness and sends the original memory
and new overflow bytes in order after RESUME. The joined failed factory accounts
for its route-local overflow once as a retirement discard. The broader sender
row still needs reliable raw custody qualification for the blocked setup cases.
[Backlog setup regression](../../internal/pkg/hunter/connection/backlog_setup_test.go).

Focused control and backlog race tests passed with `all` and `all,li`. The
full hunter stats and forwarding race suites pass with the durable-admission
fixture excluded. That fixture and the separately attempted raw PAUSE spool
fixture stop at secure-store setup because the sandbox exposes an unexpected
ancestor owner. The broader stage-accounting row remains open. The existing
legacy drop field still covers multiple stages, and destination policy denial
after sealing needs its own accounting.

## Attribution verification boundary before the batch change

The earlier scalar proof path returned complete IDs through its CPU matchers.
The batch predicate produced boolean decisions and had no production caller.
Accelerated SIP batch matching reduced named automaton results to boolean hits.
The CUDA matcher bounds returned pattern vectors to sixteen IDs per input.
The earlier socket-free scalar, boolean batch and backend tests passed with
`all,li` and the race detector. The next section records the batch change.
[Application matcher](../../internal/pkg/hunter/application_filter.go),
[CUDA result boundary](../../internal/pkg/gpuaccel/gpu_cuda_backend_impl.go).

## Complete batch attribution

The batch matcher now evaluates all applicable packet fields and SIP identity
lanes against one held policy snapshot. The existing boolean API projects the
internal attribution result. The scalar path, including selection proof
creation, uses the same field logic and ordered SIP attribution with CPU
enumeration. Existing exact phone suffix matches continue to contribute
independently of wildcard phone, user and URI results. Packet-view restrictions
apply before any application-layer match. Policy replacement and accelerator
retirement wait for the batch snapshot to finish.

The complete SIMD backend supplies named match vectors. The mapper falls back
to the CPU lane when the backend errors, returns the wrong shape or names an
invalid pattern ID. A backend with an unqualified or capped result contract
uses the full CPU set, including CUDA and OpenCL configurations. Fixtures
compare ordered scalar and batch IDs on actual SIMD execution, verify all
overlapping addresses, phone rules and JA3, JA3S and JA4 fingerprints, and
exercise malformed and opaque views, capped results, and concurrent policy
replacement. The bounded-result fixture presents sixteen of twenty matches
to demonstrate why this path needs complete enumeration. CUDA device execution
and OpenCL device execution were unavailable. The focused ordinary hunter run
and race runs for `hunter`, `hunter li`, and `tap` pass. The supported non-CUDA
build matrix, test compilation, vet and LI exclusion also pass.
[Batch matching](../../internal/pkg/hunter/application_filter_batch.go),
[attribution regressions](../../internal/pkg/hunter/application_filter_batch_test.go).

## Reliable raw destination policy refusal diagnostics

A selected product refused before staging in finite reliable replay, at the
live destination policy check, or at the spool's atomic destination check is
counted once at its disposition boundary. The gate classifies its existing state
observation without reading it again. Closed or uncertain storage still
follows the fault path. The counter lives in the reliable raw source epoch.
It uses sticky saturation and enters neither the legacy drop aggregate nor
the capture, handoff, receipt, raw sequence or durable loss coverage totals.
Heartbeat and sealed batch snapshots carry distinct observations.
[Production check](../../internal/pkg/hunter/packet_destination_access.go),
[durable admission boundary](../../internal/pkg/hunter/reliable_packets.go),
[source counter](../../internal/pkg/hunter/stats/raw_destination_refusals.go).

The processor preserves optional presence, measured zero, and independent
heartbeat and received-batch snapshots through status and topology. The
same field reaches CLI JSON and source-scoped remote Nodes and Statistics.
Current code verifies a signed fixed fixture from before the field addition.
An older typed descriptor also preserves the new presence and values in
unknown bytes through reserialization, retaining the signed batch digest.
[Status projection](../../internal/pkg/processor/raw_destination_refusal_telemetry_test.go),
[signed compatibility](../../internal/pkg/packetreceipt/raw_destination_refusals_compatibility_test.go).

The replay pressure tests switch the production gate while selected raw and
detached products are waiting for forwarding space. Both paths count the
observed destination refusal once, retain the accepted prefix and release the
refused product. The host regression checks each gate against an actual blocked
spool and verifies that the refusal consumes no sequence number and adds no
durable loss. A mutual-TLS heartbeat carries the finite pre-staging count into
processor status and topology while the queue retirement, shutdown, and legacy
drop totals stay zero. Focused ordinary and LI race tests cover the source,
wire and status projections. [Replay pressure tests](../../internal/pkg/hunter/forwarding/finite_selected_refusal_test.go),
[destination gate tests](../../internal/pkg/hunter/raw_destination_refusals_test.go) and
[processor heartbeat regression](../../internal/pkg/hunter/finite_selected_shutdown_integration_test.go).

## Physical file identity across replay and forwarding

The file-to-wire regression reads two PCAPNG sections with multiple interfaces,
a repeated argument, a filtered physical record and a truncated capture with
its original length intact. It marshals and decodes the actual packet batch
and checks file argument, section, interface, physical ordinal, emitted
sequence, exact bytes, lengths and nanosecond timestamps. Timestamp-less
records keep explicit physical absence and use synthetic zero or the pass
high-water for analysis. The excluded later timestamp advances high-water
without changing the backward packet's timestamp. The enclosing transport
epoch remains distinct from the capture epoch.
[File-to-wire regression](../../internal/pkg/pipeline/grpcadapter/offline_file_roundtrip_test.go),
[source-order tests](../../internal/pkg/capture/offline_source_integration_test.go),
[synthetic time tests](../../internal/pkg/capture/offline_synthetic_time_test.go).

The reader and wire codec now preserve the PCAPNG zero snap length marker
while enforcing their independent size bounds. Classic PCAP rejects a zero
snap length during header validation. This follows the file-format distinction.
The processor and remote monitor derive file event interface attribution from
the physical file context. The analysis view keeps its own interface metadata.
The remote path also passes the complete local record projection to analysis,
including the original byte owner when a checked recipe supplies one.
[PCAPNG format](https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcapng-06),
[classic PCAP format](https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcap-09),
[processor event regression](../../internal/pkg/processor/prepared_packet_events_test.go),
[monitor event regression](../../internal/pkg/remotecapture/offline_time_test.go).

## Hunter failover configuration and event readiness

Hunter routing selects the highest supplied layer of CLI flags, canonical
environment variables and the selected YAML file. Scalar and list selectors
at that layer are mutually exclusive. Each retry field uses its own precedence,
with strict decimal counts, explicit zero and positive durations with units.
Malformed or missing route configuration fails before debug or store setup.
The CLI tests cover ordered normalized endpoints, typed YAML, null, empty
environment, decimal text and invalid duration/count combinations. Existing
tap and processor route controls pass.
[Configuration](../../cmd/hunt/failover_config.go),
[Cobra coverage](../../cmd/hunt/failover_config_test.go).

The actual event connection manager and retained spool now have a regression
for failed attachment, rejected ingress and cancellation while policy is
pending. The stored batches keep their original identities and bytes. An
independent loss carrier arrives during initial PAUSE, then RESUME delivers
the two batches and ordered ACK retires them. Ordinary and LI race runs pass.
The preloaded raw spool/PAUSE test stopped at the signing fixture's secure-store
ancestor ownership check. Actual socket-dependent policy and raw setup
qualification remain open.
[Event backlog regression](../../internal/pkg/hunter/connection/event_backlog_setup_test.go).

## Event-only analysis and forwarding loss reasons

Missing or failing event-only analysis increments the existing analysis
diagnostic without increasing the legacy packet-drop or batch-channel total.
At the hunter sink and upstream relay, dispatcher and sink queue refusals
retain exact event ranges with the existing dispatch reason. Terminal
delivery-path failures use the transport reason. The relay preserves the
first reason for duplicate pending identities and moves both reason groups to
the sink under one operation lock. Earlier loss ranges travel with the earlier
carrier even when the queue and terminal callbacks arrive out of order.
[Hunter admission](../../internal/pkg/hunter/event_capture_admission_test.go),
[sink callback and wire coverage](../../internal/pkg/hunter/eventforwarding/loss_callback_snapshot_test.go),
[relay custody coverage](../../internal/pkg/processor/upstream/event_router_drops_test.go).

Retained older carriers preserve their bytes and original reason. New carriers
reuse the same exact range validation and independently count unsupported
kinds. Focused ordinary and LI race tests pass through the source, relay and
persistent event spool. The protected bound-relay and loopback TLS fixtures
still require host execution. Destination-block and generic event-encoding
failure classifications were still open at that point.

### Encoding, destination policy and generic analysis outcomes

The sink now checks the event kind against the negotiated catalog before
encoding. An unsupported kind retains its exact range as unsupported. A
supported event refused by the wire codec retains its exact range as transport
loss, including a Go-zero timestamp. The existing destination checks retain
assigned blocked events as policy omissions without allocating a batch or
advancing custody. A bound spool regression reopens the blocked store and
verifies the exact omission in its loss-only carrier. Older retained carriers
keep the reason and bytes already committed.
[Sink admission](../../internal/pkg/hunter/eventforwarding/sink.go),
[encoding tests](../../internal/pkg/hunter/eventforwarding/sink_test.go),
[destination tests](../../internal/pkg/hunter/eventforwarding/destination_access_test.go).

The generic event profile now publishes actual reassembly reservation
refusals in the analysis counter. The heartbeat test exercises a real
analysis failure, a negotiated unsupported kind and a supported event
rejected by the encoder. Each increments its own field. Only the two
already-assigned events contribute exact ranges. Both legacy packet-drop
fields stay zero. The processor's in-memory loss-report receipt test confirms
that repeated carriers do not add counts, that queue and policy reasons
remain separate, and that reporting leaves ordinary custody untouched.
Existing CLI JSON and remote Statistics checks preserve those fields and
render the stage populations independently. This completes the Phase 10
loss visibility item. The full telemetry lifecycle remains open.
[Generic analysis admission](../../internal/pkg/hunter/event_capture_admission_test.go),
[source heartbeat](../../internal/pkg/hunter/event_loss_status_test.go),
[processor loss report](../../internal/pkg/processor/event_loss_store_test.go).

## Native policy publication and accepted ingress

The matcher-only publication path now takes the capture buffer's existing
admission gate and sends a control marker behind both lanes. The active
consumer acknowledges it after processing the accepted predecessors. Admission
remains fenced through publication, and detached reconstruction retains the
selection snapshots acquired from its original contributors. The existing
route or run context and policy timeout govern the wait. Input fencing wakes
a waiting publisher. Event publication and strict capture replacement still
use their own drain and retirement paths.

An actual native DNS test drives the policy manager and packet producer. It
covers an accepted complete frame and split frame under the prior policy, a
split stream with a surviving original predicate, and a wholly new frame
under the new policy. The existing source-buffer tests exercise marker order,
queue admission and cancellation. Capture before source-buffer admission and
other retained evidence owners remain outside this qualification.
[Source admission barrier](../../internal/pkg/capture/packet_buffer_barrier.go),
[native DNS verification](../../internal/pkg/hunter/dns_native_path_test.go).

## Ordinary RTP selection in memory and disk queues

An ordinary processor media rule now supplies a process-local uninterrupted
lifetime token. The hunter resolves the original RTP again before sealing and
at final best-effort send admission. It retains inherited IDs only when the
currently resolved rule has the original token. The rule store keeps that token
through continuous equivalent renewals and unrelated publications. Revocation,
expiry, a changed rule or control-session replacement prevents the old product
from borrowing new authority. Ambiguous current resolution also refuses the
inherited selection. The selection epoch cannot reuse a value when the status
sequence wraps. It fails closed for new lifetimes at exhaustion.

Actual memory and disk queue tests exercise original bytes, matching IDs,
continuous renewals, unrelated changes, deletion and re-addition, expiry,
ambiguity and replaced control. The token stays in the hunter's local proof or
disk sidecar. Signed grants and committed reliable replay use their existing
verifiers. The disk sidecar retains the token within the forwarding metadata
allowance through final handoff.
[Rule lifetime](../../internal/pkg/learnedrules/store.go),
[sender revalidation](../../internal/pkg/hunter/forwarding/manager.go),
[queue regression](../../internal/pkg/hunter/remote_selection_diagnostics_test.go),
[protected capture control](../../internal/pkg/hunter/forwarding/selection_revalidation_test.go)
and [proof retention evidence](#disk-overflow-selection-proof-retention).

## Native SMS multipart selection

With keyword filtering enabled, local tap decodes the complete observed 3GPP
body before interpreting multipart structure or matching text. The supplied
positive interpretation cannot replace the observed segment, including when
the observed `Call-ID` is empty. Negative conflict, expiry and resource-limit
states are still read from the supplied metadata. The raw branch keeps the
existing reservation by reading the status enum and skipping a second decoded
copy.

Native hunter UDP and completed TCP delivery and tap's local capture and TCP
injection now verify duplicate and conflicting parts, contributor limits,
expiry, and same-ID predicate revocation between parts. The successful case
compares the contributing bytes, resulting assembly and final resource
release. Tap's direct regression also refuses supplied completion and
standalone interpretations for an incomplete observed part. Finite tap tests
exercise the actual replay clock and command path under the race detector.
This completes the Phase 10 multipart verification item. Selection
dependencies across the already-published products of one completed group
remain part of the broader queued lifetime work.
[Hunter SMS verification](../../internal/pkg/voip/hunter_sms_test.go),
[tap SMS verification](../../internal/pkg/processor/source/sms_test.go),
[tap SMS admission](../../internal/pkg/processor/source/sms.go).

## Tap activation and physical source readiness

Tap publishes successful startup after its local source has coordinated
activation and started the batch consumer. The virtual hunter shows healthy
only while the confirmed capture generation is active and current policy
permits processing. Cancellation, joined EOF, and replacement invalidate
readiness independently of the last observed capture telemetry.

The two-source production-path fixture blocks the second activation with
records already available and observes no reads or advertised readiness. It
checks rollback, successful replacement, exact Ethernet and SLL2 bytes,
different captured and wire lengths, submicrosecond timestamps, distinct
names, shared capture epoch and a known cooked interface index of 37 through
native tap batches. Existing shared capture and processor paths qualify file
and transformed representations. This closes the Phase 4 tap parity item.
[Activation state](../../internal/pkg/processor/source/local_readiness.go),
[two-source regression](../../internal/pkg/processor/source/local_readiness_test.go),
[tap startup](../../cmd/tap/runtime.go).

## Native SIP TCP expiry during replay

Accepted records advance idle SIP TCP retirement even when they do not enter
the SIP assembler. Old TCP completions drain before advancing the native call,
media and SMS clocks. The actual tap PCAPNG test releases both original SMS
contributors before the UDP record that reaches the idle deadline. Hunter
coverage observes one nanosecond before the deadline, at the deadline, and
across a backward observation while keeping the pass clock monotonic. Both
fixtures reproduced the failure using the earlier drain-only wiring. The
broader all-protocol expiry and pass-reset item remains open.
[Shared assembler](../../internal/pkg/pipeline/reassembly.go),
[hunter VoIP capture](../../cmd/hunt/voip_capture.go),
[tap observation order](../../internal/pkg/processor/source/sms_observation_clock.go).

## SSH and DNS notice verification through event ingestion

The production hunter analysis, dispatcher and spool feed real processor event
ingestion through in-process gRPC. SSH fixtures verify endpoints and role
orientation with SYNACK-first order, distinct directional HASSH, unknown-role
suppression, and the cleartext boundary at NEWKEYS. Optional unsupported SSH
loss retains its assigned range. DNS fixtures verify scoped bounded evidence
and a fresh detector generation after a policy change on the same settled
spool. Hunter registration also rejects a peer that omits required NOTICE
support. Five LI race runs pass. The host listener and authenticated network
path remain part of integration qualification. This closes the scoped Phase 10
SSH and DNS notice verification item.
[Hunter and processor event path](../../internal/pkg/hunter/protocol_event_spool_path_test.go),
[required notice registration](../../internal/pkg/hunter/connection/dns_notice_registration_test.go).

## Selected packet product snapshots

Hunter and tap count envelopes that survive seal-time selection, before queue
or custody admission. Normalization failures and seal-time revocations never
enter this count. An already-sealed product can later be refused by the queue,
revalidated at handoff or retired. Sending, replay, receipt and consumer retry
do not create another selection. Native batch snapshots now observe their own
seal-time refusals together with the selected count, and later consumer
revalidation cannot rewrite a published snapshot.

Heartbeat, topology, received batch reports, CLI JSON and remote Nodes and
Statistics keep the cumulative source counter and availability. Older peers
and event-only hunters omit it. The exact maximum and sticky saturation stay
distinct. Legacy signed fixtures still verify with the field absent. Older
typed readers preserve new selected count bytes, including explicit zero,
through deterministic reserialization. Other stage-accounting and telemetry
lifecycle requirements remain open.
[Hunter seal and queue tests](../../internal/pkg/hunter/forwarding/queue_refusals_test.go),
[native seal and consumer tests](../../internal/pkg/processor/source/queued_boundary_refusals_test.go),
[processor projection](../../internal/pkg/processor/raw_destination_refusal_telemetry_test.go),
[signed wire compatibility](../../internal/pkg/packetreceipt/raw_destination_refusals_compatibility_test.go).

## Coherent capture counters in hunter heartbeats

The run-owned collector now supplies heartbeat capture-drop, demotion and
capture-queue retirement counts from the same barrier as the aggregate,
epoch and saturation marker. The earlier capture sample still supplies queue
gauges. Legacy collectors retain their per-buffer projection. A controlled
test pauses a heartbeat after its queue sample and seals a batch after a
second capture drop and explicit queue retirement. The previous path reports
one capture drop where the same collector's sealed batch reports two. The
fixed path preserves the batch's cumulative counts and transitions from exact
maximum to saturated overflow. Hunter and LI race tests also cover buffer
replacement and legacy gauges. Wider telemetry qualification remains open.
[Heartbeat publication](../../internal/pkg/hunter/connection/heartbeat.go),
[heartbeat and sealed-batch regression](../../internal/pkg/hunter/connection/counter_snapshot_test.go).

## Preloaded backlog behind startup policy and flow control

The real hunter connection manager attaches to an in-process gRPC processor
with one packet batch in memory and one already spilled to disk. Both orderings
of policy publication and RESUME hold the two batches until both conditions
allow sending. The processor receives the original batch payloads in order and
the collector records zero drops. The same startup path verifies delayed policy
for a retained event spool. Focused checks for failed attachment, rejected
ingress, factory failure and the event loss carrier pass five race runs in both
hunter and all/LI builds. Releasing admission before pending policy publication
reproduces premature backlog transfer. The host raw custody test passed five race-enabled runs. After refused
attachment, the durable event test closes and reopens the spool and verifies
both original records and the offer frontier before releasing the route.
[Memory and disk startup](../../internal/pkg/hunter/connection/packet_backlog_policy_test.go),
[pending policy for packet and event startup](../../internal/pkg/hunter/connection/admission_test.go),
[failed event setup](../../internal/pkg/hunter/connection/event_backlog_setup_test.go).

## Original selection across a forwarding route replacement

A paused hunter captures and seals original packets into its shared memory
queue. The old route joins and closes before the replacement resumes. The
replacement delivers exact originals for equivalent policy and surviving
original matches, trims withdrawn IDs, and rejects packets whose only matches
were revoked or newly added. Fresh traffic verifies progress under the new
policy using its own selection evidence. The new regression passes with the
disk-sidecar lifetime, tamper and pre-custody tests in five LI race runs.
Reopened reliable-store qualification remains open.
[Route replacement and original wire bytes](../../internal/pkg/hunter/queued_selection_test.go).

## Strict ordinary RADIUS configuration

The shared resolver selects changed flags, exact environment values, native
selected-file values and defaults in priority order. Empty supplied values,
null leaves, fractional ports and malformed durations fail with the selected
setting's name. Ports keep decimal comma-list and typed YAML support. Duration
parsing retains the checked value and its unit. Hunt and tap prepare the same
per-execution candidate before their debug listener and consume it once in the
runtime entry point. Sniff already resolves the same settings before creating
capture and output owners. Other Phase 1 settings and effective diagnostics
remain open.
[Shared resolver](../../internal/pkg/radiusconfig/input.go),
[typed source checks](../../internal/pkg/radiusconfig/input_test.go),
[hunter preflight](../../cmd/hunt/radius_config_test.go),
[tap preflight](../../cmd/tap/radius_config_test.go).

## Native replay expiry before selection

Hunter forwarding advances its native replay owner before an accepted record
can take the learned-selection or protocol fast path. An in-flight observation
holds the capture producer while releasing the packet-processing mutex for
older callbacks that must reenter it. Policy publication and capture retirement
join this boundary. Authority remains on its original clock. If native expiry
fails, the hunter reports the original cause, joins finalization and seals the
accepted prefix. The actual SIP regression leaves an INVITE behind a TCP gap,
then proves that a later learned-selected UDP record retires the SIP state and
delivers its checked callback first. The forwarding regression additionally
checks denied production, expiry of authority and a genuine zero timestamp.
The focused ordinary hunter tests pass five times and the LI race tests pass
eight times. The all-owner replay item remains open.
[Forwarding boundary](../../internal/pkg/hunter/forwarding/manager.go),
[guarded native SIP callback](../../cmd/hunt/voip_replay_clock_test.go),
[failure and accepted prefix](../../internal/pkg/hunter/forwarding/native_replay_observation_test.go).

## ESP replay ageing and paced source cancellation

The shared ordered file cursor ages ESP SPI and IPv6 fragment associations by
capture high-water. A nanosecond PCAP fixture advances time with a BPF-excluded
record and follows it with an earlier physical observation. Old associations
stay expired while the exact original timestamp and frame are preserved.
Live readers retain their wall-clock cache behaviour. A native local source
test cancels during a replay pacing gap between two physical observations.
One historical product remains published. The accepted-prefix time and pass
epoch remain intact, a second pass does not start, and the downstream consumer
retains the reservation until it releases the product. Complete capture and
local source race suites pass under LI. Active hunter reconnect and complete
multi-profile verification remain open.
[ESP replay regression](../../internal/pkg/capture/offline_source_integration_test.go),
[paced source cancellation](../../internal/pkg/processor/source/offline_pacing_cancellation_test.go).

## Effective offline reader limits

The version 1 effective-resource JSON view includes all six offline reader
limits. The diagnostic and hunter startup paths use the same strict numeric
resolver and workspace validation. Each row carries its selected value,
provenance, unit and scope. Live views mark the limits inapplicable. The offline
view shows the temporary storage limit as inactive for native source-order
streaming. Tests verify YAML and environment priority, default provenance,
relationship errors and exact integer output while leaving the configuration
unchanged and omitting private input paths. The ordinary CLI packages and
focused hunter, tap and shared resolver races pass. Other configuration
diagnostic requirements remain open.
[Resource projection](../../internal/pkg/hunterconfig/report.go),
[runtime and diagnostic validation](../../internal/pkg/captureconfig/offline_reader.go),
[show command regression](../../cmd/show/config_test.go).

## Resource availability in fleet statistics and CLI JSON

Hunter and topology JSON now expose RSS availability and the memory-limit
state alongside byte counts. Fleet CPU and RSS report coverage over usable
hunter samples. Memory pressure uses pairs of available RSS and positive finite
limits. Unlimited hunters still contribute their RSS to the total. Coverage
exercises measured zero, explicit unavailability, finite zero, future states,
overflow and compatible legacy observations. The full TUI component suite and
ten focused LI race repetitions pass, and status client race checks pass with
the three TCP-loopback cases excluded. Other telemetry stage and lifecycle
requirements remain open.
[Fleet metric aggregation](../../internal/pkg/tui/components/statistics_resources.go),
[JSON availability](../../internal/pkg/statusclient/resource_telemetry_test.go).

## Finite best-effort packet replay transport preparation

The finite sender queue keeps one run-owned bounded memory channel. A paused
sender backpressures sealed production when it fills. A joined replacement
can resume an unattempted head before later batches. An unsuccessful or
uncertain actual send remains incomplete across route replacement. The sender
preserves exact original file sidecars on a negotiated original-view stream
and rejects downgrade. The finite queue uses memory while the existing disk
overflow store lacks file-sidecar custody.

The sender proposes the file profile with an explicit payload-free,
sequence-zero request carrying the transport pass identifiers. Both
registration and readiness must select file provenance and original views.
The stream pins those labels independently from the physical record facts and
rejects late negotiation. An ordinary probe still receives legacy file
provenance selection zero. The processor rejects malformed, late, unauthorized
or unsupported file requests before receipt accounting and packet processing.
The probe preserves existing field numbers and signed custody bytes.
[Finite queue and sender tests](../../internal/pkg/hunter/forwarding/finite_replay_queue_test.go),
[canonical packet transport shape](../../internal/pkg/packetwire/best_effort_offline.go),
[hunter readiness](../../internal/pkg/hunter/connection/best_effort_replay_test.go),
[processor refusal before receipt](../../internal/pkg/processor/best_effort_replay_stream_test.go).

## Finite event replay after acknowledgement loss

A nanosecond PCAP drives two actual hunter capture passes through the event
analyzer, sender and processor ingress. The processor accepts the first batch,
then the test interrupts its acknowledgement. The joined sender leaves the
exact sealed bytes pending and the first capture epoch intact. Reconnecting to
the same receiver settles the pass without duplicate output. Production then
starts the next pass with a new capture epoch, exact backward physical
timestamps, fresh flow identity, and increasing event sequence under the same
run-owned producer session. Capture accounting counts physical records once
per pass and reservations settle. This covers reconnect with sealed output
pending for the memory-only event profile. Active-reader reconnect and reliable
host qualification remain open.
[File replay and processor ingress](../../internal/pkg/hunter/offline_event_reconnect_test.go).

## Best-effort historical receive ownership and EOF confirmation

A verified processor replay stream pins the current packet registration, the
file pass labels and the client certificate. The bounded volatile receiver
keeps one pass per hunter and remembers its immediately preceding retired
identity. A replacement stream for the current pass must present the same
certificate. An already processed sequence or changed physical capture epoch
is refused before receipt accounting. A detached stale owner's accepted
outputs join before its slot can be reused. Historical packet reports use the
same exact file representations and the processor's historical analysis path.
Reliable custody keeps its own identities and store.

An intentional client half-close confirms EOF after call, PCAP, event and
applicable LI work joins. Normal reconnect teardown cancels the stream. A
lost acknowledgement to a successfully submitted batch leaves the run
incomplete when the old transport stops. The sender validates the offered and
acknowledged frontier and retains confirmed EOF for the same active owner.
The receiver can send RESUME after pressure clears while a paused producer
has no data in flight. The in-process gRPC test holds a call finalizer and
observes terminal success only after release. Additional tests cover lost
acknowledgement, reused or mismatched identity, competing attachments,
retired capacity and isolation from ordinary streams.

Finite producer admission now reports the first retained-payload or metadata
failure after the accepted prefix settles. Native callbacks check current
selection before preparing finite replay metadata. The ordinary capture
path retains its existing admission. Prepared replay also reports rotating
PCAP write failure through checked ingress. Processors require the prepared
call namespace and a compatible configured output before selecting readiness.
Native payload backpressure and broader replay history qualification remain
open. The public best-effort file gate stays in effect.
[Receiver and lifecycle](../../internal/pkg/processor/best_effort_replay.go),
[actual ingress and joined EOF tests](../../internal/pkg/processor/best_effort_replay_stream_test.go),
[prepared analysis and output tests](../../internal/pkg/processor/prepared_best_effort_test.go),
[sender EOF and handoff tests](../../internal/pkg/hunter/connection/best_effort_replay_eof_test.go),
[ordered sender settlement](../../internal/pkg/hunter/forwarding/delivery.go),
[producer failure tests](../../internal/pkg/hunter/forwarding/finite_replay_production_failure_test.go),
[native metadata tests](../../internal/pkg/hunter/finite_replay_metadata_failure_test.go).

## Run-owned packet replay and ordinary raw backpressure

The typed hunter starts a separate producer for each finite best-effort packet
pass. The producer owns the reader's output queue and transport labels. A
payload reconnect can replace the sender within the same registration while
preserving the reader, capture authority and pacing. A batch that never
reached the RPC stays ahead of later batches on a safe replacement. A sent
batch with an uncertain acknowledgement or a lost terminal response leaves
the run incomplete. Another physical pass starts with fresh transport labels
and a new capture-policy generation after the previous source, producer and
receiver finish. The new pass inherits the run's existing authority and
deadlines. A delayed callback from the previous generation cannot mutate
native parser state or stage an output for the new pass. Typed configuration
requires verified mutual TLS and a memory queue for this profile.

Ordinary file selection pauses on transient pressure in the shared forwarding
payload pool. One raw record at a time holds a reservation in that pool, and
the producer flushes accepted partial batches before waiting. It checks
the original selection and capture authority again after waking. A real PCAP
fixture exercises the paused sender and explicit EOF barrier and compares
the original bytes, backward nanosecond timestamps and physical capture epoch.
An impossible record and metadata reservation remains an explicit production
failure. A native callback inside a parser or policy transaction can still
encounter a transient allocation failure. The public CLI keeps its packet
profile gate until native callbacks can wait outside their locks for payload
and queue capacity, then revalidate before publishing deferred products.

Eligible processors reserve the historical analysis namespace before network
ingress. Ordinary live call identities and correlation hashes remain stable
when historical input starts. History uses scoped identities, and the legacy
watch view continues serving ordinary live calls. A processor that sends
packets to an upstream processor still refuses this replay profile. The
in-process receiver regression verifies that EOF waits for accepted output
and settles only the matching owner.

[Run-owned producer](../../internal/pkg/hunter/offline_best_effort.go),
[real file fixture](../../internal/pkg/hunter/offline_best_effort_test.go),
[shared-buffer backpressure](../../internal/pkg/hunter/forwarding/finite_raw_payload_test.go),
[native callback generation checks](../../internal/pkg/hunter/forwarding/capture_policy_state_test.go),
[payload reconnect and EOF](../../internal/pkg/hunter/connection/best_effort_replay_eof_test.go),
[processor composition and live identity](../../internal/pkg/processor/best_effort_replay_startup_test.go).

## Native mail and three-pass network replay

The native mail publisher keeps the selected original at the head of its ordered
queue while it waits outside parser locks. It reserves packet and metadata
capacity together and revalidates selection after waking. The SMTP fixture uses
a paused sender and a 640-byte forwarding pool. It delivered file records 3, 4
and 5 in order, retained the matched subject, and released every reservation.
The parser and mail store continue to enforce their configured limits.
[SMTP replay fixture](../../internal/pkg/hunter/finite_best_effort_mail_test.go).

An integration test starts the hunter and processor over verified mutual TLS.
It holds and releases a real processor event sink at each EOF and reads the PCAP
before processor shutdown. Three passes produced nine exact records with
independent pass identities on one registration. A hunter presenting a valid
certificate for a different source was refused before capture. The test passed
three race-enabled host runs.
[Hunter and processor integration](../../internal/pkg/hunter/offline_best_effort_integration_test.go).

## Ordered DNS, HTTP and TLS file replay publication

The finite file producer waits for forwarding capacity outside the native parser
and capture-policy locks. Each protocol keeps the oldest selected original and
its metadata until the sender settles it. EOF waits for pending publication.
When a policy changes during a wait, the sender rechecks selection and the
producer checks the generation before processing the next record.
[Forwarding regression](../../internal/pkg/hunter/forwarding/native_replay_observation_test.go).

After native processing consumes the input, the reader can release its raw bytes
while holding the next record at the input gate. If a generic output still needs
the input, the sender instead checks whether the input and selected output can
fit together. An impossible reservation returns an error, so the producer can
report incomplete replay.
[Capture ownership tests](../../internal/pkg/capture/finite_forwarding_payload_test.go)
and [forwarding capacity tests](../../internal/pkg/hunter/forwarding/finite_retained_payload_test.go).

Three file-backed hunter tests pause and resume the route while selected output
is pending. DNS preserves the reconstructed question, transaction ID and domain
filter ID. HTTP preserves the host, path and host filter ID across a split
request. TLS preserves the contributing ClientHello packets and SNI filter ID.
Each fixture verifies original bytes and order, zero hunter drops and release of
the forwarding byte reservations.
[DNS](../../internal/pkg/hunter/finite_best_effort_dns_test.go),
[HTTP](../../internal/pkg/hunter/finite_best_effort_http_test.go) and
[TLS](../../internal/pkg/hunter/tls_finite_publication_test.go).

## Best-effort packet replay from the hunter command

Packet-mode file input now uses the configured delivery profile, including the
best-effort default. Command preflight requires verified mTLS and refuses disk
overflow for best-effort files. The processor negotiates file provenance before
capture starts. At EOF, the hunter waits for the processor to settle accepted
output. Failed or uncertain transport handoffs fail the pass. [Command preflight](../../cmd/hunt/offline_config_test.go)
and [receiver readiness and EOF](../../internal/pkg/processor/best_effort_replay_stream_test.go).

A subprocess runs `hunt voip` against a processor with a SIP user filter and a
PCAP writer. Across three file passes, the writer receives the exact selected
SIP and associated RTP frames with their original timestamps. The unrelated
SIP identity is excluded. The test reads the PCAP before processor shutdown.
The RADIUS file regression pauses and resumes the sender and verifies that
the response inherits the request's original attribution.
[VoIP command and processor](../../cmd/hunt/voip_best_effort_integration_test.go)
and [RADIUS file replay](../../internal/pkg/hunter/offline_best_effort_test.go).

TCP SIP releases the capture-policy lock between messages from a single
record. The replay owner can publish each accepted message while the parser
finishes that record or an EOF flush. Tests cover 300 messages in one record
and 300 released behind a TCP gap at EOF. An initially untimed record can
publish before the first timestamp, and a later time advance waits for older
SIP output before expiring its evidence.
[TCP burst and cancellation cases](../../internal/pkg/voip/finite_sip_publication_hunter_test.go)
and [replay clock regressions](../../cmd/hunt/voip_replay_clock_test.go).

Immediate RTP borrows the current file record until admission. Buffered RTP
retains the physical record and the call-selection evidence that selected it.
Multipart SMS retains each contributor until the completing drain publishes
or cancels it. A separate test keeps the route paused during a management
policy replacement and checks that the cursor, producer, stream and byte
reservations are released after refusal.
[Immediate RTP](../../internal/pkg/hunter/finite_best_effort_rtp_test.go),
[buffered RTP](../../internal/pkg/voip/buffered_rtp_hunter_test.go),
[multipart SMS](../../internal/pkg/voip/hunter_sms_test.go) and
[policy refusal under backpressure](../../internal/pkg/hunter/finite_policy_backpressure_integration_test.go).

## Reconnecting a paused file reader

The file-backed DNS integration test pauses a one-batch route until the native
processor has retained selected input and the PCAP still has unread records.
The peer then closes the packet stream before receiving a data batch. The
replacement stream resumes the same cursor, capture epoch, producer and
registration. DNS processing stays at the same record while the route is
paused, and the physical reader still has unread input after reconnection.
The subsequent configured pass starts with a new physical epoch and DNS owner.
The receiver checks file ordinals, original packet bytes and timestamps, DNS
query and filter ID for both passes. EOF releases native and forwarding
reservations. [Active-reader reconnect test](../../internal/pkg/hunter/finite_best_effort_reconnect_integration_test.go).

Cancellation while waiting for a capture queue and cancellation during a
timestamp pacing interval have their own tests. They check the final accepted
prefix and the source join. The independent authority-expiry test freezes
capture time while allowing the authorization to expire.
[Queue cancellation](../../internal/pkg/hunter/capture/offline_integration_test.go),
[pacing cancellation](../../internal/pkg/capture/offline_pacing_test.go) and
[authority expiry](../../internal/pkg/hunter/replay_authorization_expiry_test.go).

## Effective replay count and pacing

`lc show config --effective --source offline` reports the requested and
effective total pass count and timestamp pacing flag from the hunter settings.
The defaults are one pass and unpaced input. With `--source live`, both
rows retain the requested values and their source, with status
`inapplicable` and a null effective value. The report can inspect a
configuration that names a nonexistent PCAP without opening or printing its
path. Tests compare the report with hunter flag resolution, exercise YAML
and environment overrides, and verify explicit false pacing.
[Command diagnostics](../../cmd/show/config_test.go)
and [hunter flag precedence](../../cmd/hunt/reconstruction_report_test.go).

### Event custody through rollback and producer replacement

A reliable processor acknowledges ordinary event batches after their WAL record has been synced. If a write or sync fails, the processor may retry admission once it has durably restored the previous file length. A failed rollback now fences the open owner. The ordinary stream withholds acknowledgements, including duplicates. The loss-report RPC also withholds receipts, and status reports uncertainty. Shutdown preserves both the WAL and the last checkpoint. On reopening the directory, recovery syncs the WAL before dispatching complete records and truncates a torn tail. The storage format is unchanged. The [WAL rollback regressions](../../internal/pkg/processor/event_wal_rollback_test.go) exercise partial writes, failed syncs, both rollback outcomes, reopening, duplicate requests, the registered loss RPC and processor shutdown.

An event sender waiting on a blocked destination checks its source and producer session under the spool lock before running retention. A delayed callback from the old producer can no longer expire a replacement producer's retained batch. The [sender rotation regression](../../internal/pkg/hunter/eventforwarding/destination_access_test.go) delays the old owner, rotates the producer, advances time past retention, then verifies that only the current owner can expire its batch and record the loss. Receiver-side stream registration binding remains open.

### Capture loss between reports

A finite capture pass can finish between two heartbeat samples. The hunter now samples the joined capture buffer before each replacement. Heartbeat, sealed batch and retirement use the same run-owned counters for regular and SIP queue refusals. SIP demotion and abandoned queue products remain available as separate outcomes. [File-pass regression](../../internal/pkg/hunter/capture_loss_sampling_test.go) and [heartbeat and batch comparisons](../../internal/pkg/hunter/connection/counter_snapshot_test.go).

Race-enabled restart tests verified that three retained packet products reach the receiver and advance committed custody exactly once. Restoring event backlog preserves the producer identity and bytes while a fresh delivery observer starts with zero send attempts. Native tap status and sealed batches preserve the same source epoch and cumulative buffer tail. Exact maximum and positive overflow are distinguished across collection and route changes. [Raw packet restart](../../internal/pkg/hunter/reliable_packets_integration_test.go), [event failover and restart](../../internal/pkg/hunter/event_destination_failover_integration_test.go), [event counter boundaries](../../internal/pkg/hunter/eventforwarding/delivery_counters_test.go) and [native snapshot barriers](../../internal/pkg/processor/source/local_counters_test.go).

Barrier tests distinguish queue refusal from successful disk spill before dequeue, a failed whole-message send from successful handoff, and duplicate packet or event acknowledgements from new custody. The event-only run verifies zero raw packets at both processors. At final shutdown a queued three-product batch and a two-product unsent replay head each release their products once. Repeated cleanup leaves counts and reservations stable. [Queue admission](../../internal/pkg/hunter/forwarding/queue_refusals_test.go), [send completion](../../internal/pkg/hunter/forwarding/handoff_accounting_test.go), [packet receipts](../../internal/pkg/hunter/packetforwarding/delivery_test.go) and [final shutdown](../../internal/pkg/hunter/forwarding_payload_integration_test.go).

The local best-effort disk buffer counts successful batch writes, successful batch reads and full-buffer refusals within one buffer lifetime. These three counts clamp on positive overflow and share a sticky marker and epoch. Pending batches and current bytes still come from actual retained records. Replacing a buffer creates a new epoch. The forwarding manager exposes these observations through its local getter. [Counter, gauge and replacement tests](../../internal/pkg/hunter/buffer/metrics_concurrency_test.go).

Verification used the committed event definitions. The all-tag suite passed with the offline sniff stdout golden excluded. That test timed out separately while writing to its undrained pipe. The LI suite, LI exclusion check and full CUDA build/vet matrix passed. The GPU package also passed with fresh kernels on an available CUDA device, including transfer, pattern matching and end-to-end execution. Manual validation and builds passed for English, German and Catalan.

### Effective promiscuous capture and empty-selection policy

The effective configuration report now shows the requested promiscuous setting, its source and its applicability to live capture handles. It also reports the empty-selection policy for live and offline input. Both values come from the resolvers used by hunter startup. [CLI coverage](../../cmd/show/config_test.go) and [comparison with hunter startup](../../cmd/hunt/reconstruction_report_test.go).

### Registration ownership on ordinary event streams

Hunter and processor registration now negotiate `event_stream_registration_version` independently of loss-report and heartbeat options. Version 1 supplies a fresh 32-byte generation. An ordinary event RPC sends it as binary gRPC metadata. The sender verifies receiver confirmation and the accepted Open before offering retained work. Loss-report RPCs retain their own registration identity. At version 0, a new receiver still pins an accepted Open to its local registration, but it cannot distinguish a delayed legacy Open from a new one with identical peer identity and profile. Spools, WAL records and event identities retain their existing formats. [Registration messages](../../api/proto/management.proto), [stream metadata](../../internal/pkg/eventregistration/registration.go), [hunter negotiation tests](../../internal/pkg/hunter/connection/event_stream_registration_test.go) and [upstream negotiation tests](../../internal/pkg/processor/upstream/event_destination_test.go).

The receiver checks the registered event kinds and verified peer certificate, then holds the exact hunter or relay registration through the local admission decision, including durable WAL sync and duplicate acknowledgement decisions. The server releases ownership before sending the response. A replacement retires idle streams and rejects queued work under the old registration. A delayed versioned Open receives a retryable status after re-registration, removal or a change to packet mode. Multiple authorized routes for the same source retain independent stream ownership and share ordinary custody deduplication. An explicit relay-origin map restricts foreign ordinary event origins. Without a configured map, ordinary event hierarchies retain their established forwarding behavior. [Receiver logic](../../internal/pkg/processor/event_stream_owner.go), [direct ownership](../../internal/pkg/processor/hunter/event_registration_test.go), [relay ownership](../../internal/pkg/processor/downstream/event_registration_test.go) and [mTLS and WAL regressions](../../internal/pkg/processor/event_stream_registration_test.go).

Only the producer updates the relay’s accepted event kinds. Registration waits until each local admission using the previous profile has finished, including recording an unsupported-kind loss. A delayed stream acceptance cannot overwrite the replacement profile. Retirement joins the event stream and its control workers before reconnecting. The sender rechecks cancellation after acquiring the spool mutation guard for payload offers, independent loss offers, acknowledgements and blocked-route retention. Tests hold each mutation at the guard and check the retained batch and both offer frontiers after cancellation. [Relay handover tests](../../internal/pkg/processor/upstream/event_route_profile_test.go) and [sender cancellation tests](../../internal/pkg/hunter/eventforwarding/destination_access_test.go).

### Effective event spool byte limit

`show config --effective` uses the same unsigned byte-count setting and forwarding-mode interpretation as hunter startup. `hunter.events.spool.max_bytes` defaults to 1 GiB and accepts an explicit zero for unlimited logical pending bytes. It applies in both event delivery profiles. In packet mode the report retains the requested value and source and sets the effective value to null. CLI and report tests cover precedence, explicit zero, the maximum unsigned 64-bit count and overflow. [Startup tests](../../cmd/hunt/event_spool_size_config_test.go), [effective report tests](../../cmd/show/config_test.go) and [operator reference](../../cmd/show/README.md).

### Registration ownership during reliable packet custody

After Open, direct and relayed reliable streams pin the exact registration through offline format preparation, local custody admission and receipt signing. Each retirement poll reacquires the registration. The receiver releases it before waiting for the next poll or sending a response. A replacement waits for an admitted write. If cancellation or replacement wins before admission, the old operation cannot create a pending packet, loss range or session seal. A durable seal can still settle locally after disconnect and be acknowledged on retry. [Custody admission](../../internal/pkg/processor/reliable_packets.go), [retirement handling](../../internal/pkg/processor/reliable_retirement.go), [mTLS and shutdown tests](../../internal/pkg/processor/reliable_custody_registration_test.go), [direct registration tests](../../internal/pkg/processor/hunter/raw_destination_authentication_test.go) and [relay registration tests](../../internal/pkg/processor/downstream/raw_destination_authentication_test.go).

A version-zero packet stream that sends its first request only after same-ID re-registration can still attach to the new registration. Updated peers can negotiate [packet stream registration](#packet-stream-registration-and-readiness). Direct filter subscriptions now negotiate their own registration binding.

`make test` passed with the committed event API and no test exclusions, including the offline sniff golden. The CUDA build and vet matrix, LI exclusion check, manual checks and all three manual builds passed. The ordinary processor race suite and both registration manager race suites passed. The newer custody regressions passed five race-enabled runs. At `8b088075`, the combined `all li` processor race suite failed while the retirement fixture was activating an unsupported IPv6 raw-IP interception target. The [corrected retirement fixture](../../internal/pkg/processor/offline_li_retirement_test.go) now activates a supported SIP target, sends the matching INVITE through encrypted custody, then sends RTP carrying the filter inherited from that call. It compares the delivered bytes, holds the real reorder callback while a sibling session makes progress, and verifies the signed retirement receipt after the callback finishes. The focused tests passed ten race-enabled runs and the full `all li` processor race suite passed.

### Effective event spool retention age

Hunter startup and `show config --effective` share the parser for `hunter.events.spool.max_age`. Both preserve the 24-hour default, explicit zero for unlimited age, and the maximum duration of 9,223,372,036,854,775,807 nanoseconds. Tests compare the startup candidate with the reported duration and cover flag, environment and file precedence, overflow and positive inputs that would round to zero. The CLI reports a null effective value in packet mode. [Shared resolver](../../internal/pkg/hunterconfig/event_spool_age.go), [startup comparison](../../cmd/hunt/event_spool_config_test.go) and [report tests](../../cmd/show/config_test.go).

### Direct filter subscription handover

A hunter requests version 1 at registration. The processor issues a fresh 32-byte generation, independent of forwarding mode. The hunter echoes that value on its direct `SubscribeFilters` request and checks the processor’s confirmation before consuming the first streamed update. The processor validates the generation and, when registration used a verified client certificate, the subscribing peer’s certificate. Version 0 retains legacy compatibility, including clients that subscribe without registering. Signed shared-policy subscriptions use their existing service. [Management protocol](../../api/proto/management.proto), [client registration tests](../../internal/pkg/hunter/connection/filter_subscription_registration_test.go) and [subscription worker tests](../../internal/pkg/hunter/filtering/subscription_registration_test.go).

The receiver checks registration ownership again when it installs the subscriber channel, after building the snapshot. Replacement or removal retires an idle versioned subscriber. Filter distribution records each enqueue or timeout against the registration that owned the subscriber channel. If that registration has been replaced, the old outcome cannot change the replacement hunter’s failure count or last-failure timestamp, or count as a successful delivery. Real mTLS tests exercise delayed and malformed requests, a second certificate for the same identity, downgrade to version 0, and live updates to the surviving subscriber. [Registration guard](../../internal/pkg/processor/hunter/filter_subscription.go), [channel installation](../../internal/pkg/processor/filtering/filter_subscription_owner_test.go) and [mTLS service tests](../../internal/pkg/processor/filter_subscription_registration_test.go).

The full `make test` target passed against the committed event API. The LI-enabled processor, hunter registry and filter manager passed under the race detector, as did the hunter connection and subscription packages. The build and vet matrix including CUDA, the LI exclusion check, and all three manual editions passed.

### Packet stream registration and readiness

Packet-mode hunter and relay registrations can select version 1 and issue a fresh 32-byte generation. The sender presents it on the packet RPC. The receiver returns a confirmation header with its first control after validating the registration and the opening request. When registration used a verified client certificate, the receiver also checks the leaf presented on the stream. An obsolete or missing generation on a versioned route returns `Aborted`. A different verified leaf using the current generation receives `PermissionDenied`. Version 0 retains the earlier wire behavior and its delayed-Open limitation. [Wire fields](../../api/proto/management.proto) and [mTLS handover tests](../../internal/pkg/processor/packet_stream_registration_test.go).

Direct live readiness carries no packet payload. File replay must confirm each new stream, including when reopening for the next pass. Reliable forwarding checks confirmation on the RPC that supplies the signed readiness receipt before offering retained data. At a relay, outgoing packet metadata is scoped to the upstream registration. A client negotiating events can use this handshake when both peers explicitly select packet fallback. [Direct sender and replay tests](../../internal/pkg/hunter/connection/packet_stream_registration_test.go), [reliable sender tests](../../internal/pkg/hunter/packetforwarding/packet_stream_registration_test.go) and [upstream relay tests](../../internal/pkg/processor/upstream/packet_registration_test.go).

On all five direct and relay routes, the mTLS test delays the first message across re-registration, retries with a different certificate, attempts a payload-bearing Open, then checks a fresh stream after downgrade. Neither refusal nor successful version-one readiness changes the last-contact time, packet and batch counters, or custody store. A version-zero direct sender can still deliver its first batch as the opening message. [Five-route compatibility tests](../../internal/pkg/processor/packet_stream_registration_test.go).

An idle versioned receiver now observes when its registration is replaced or removed. A replay sender can reconnect the same pass without sending another message on the previous stream. The central reliable proxy also observes both route lifetimes. Losing the upstream route returns `Unavailable` to a silent downstream sender, and replacing the downstream registration returns `Aborted` while upstream readiness is pending. The upstream manager waits for its proxy worker to exit before publishing a successor. [Idle packet and replay tests](../../internal/pkg/processor/packet_registration_idle_test.go) and [two-hop proxy lifetime tests](../../internal/pkg/processor/reliable_proxy_lifetime_test.go).

Replay checks its registration when attaching a pass, preparing the first capture and accepting EOF. The first accepted batch records the capture epoch and receiver receipt under the same registration. Output processing and finalization keep the pass lease until they finish. The regression replaces the registration immediately before data and EOF admission, then verifies the successor can set its own capture epoch, deliver its first packet and finish. [Replay admission regression](../../internal/pkg/processor/best_effort_replay_registration_test.go).

When the old replay peer stops reading, a blocked readiness response or batch acknowledgement releases the handler's pass lease on registration retirement. The transport worker holds the current message through the gRPC call. A same-pass successor can finish while that old write is still blocked. [Blocked readiness and acknowledgement tests](../../internal/pkg/processor/packet_registration_send_test.go).

The full `make test` target passed, as did the affected packages under `-race -tags "all li"`, the build and vet matrix including CUDA, and the LI exclusion check. The tests used the committed event schema through a Go overlay. Manual translation checks and all three edition builds passed.

### Dependency and generator verification

From the parent of `b069568b` through `e7278dd9`, 255 implementation commits changed no module version, tool pin, container image, runner or GitHub Action. Six commits modified source in the local gopacket fork. The required `github.com/google/gopacket` version, v1.1.19, is the latest tagged release for that module path. The fork retains project-specific socket filter and drain operations. GitHub Actions listed no runs for the audited HEAD or the implementation period starting October 30, 2026. [Module release](https://proxy.golang.org/github.com/google/gopacket/@latest) and [local fork rationale](../../third_party/gopacket/LIPPYCAT_PATCH.md).

The management API with packet registration was generated twice using protoc 36.2 and protoc-gen-go 1.36.12. The compiler archive matched the published SHA-256 `121f6c7afe1d4d0e3ea6aab9432038599250134cbf4474cb1167d2c7decd4278`. Both outputs matched byte for byte. Applying these tools to the preceding management schema confirmed that this change adds six fields across four registration messages. Historical data API output carries its earlier generator banner. The gRPC service generator was also checked at v1.6.2. [Compiler release](https://github.com/protocolbuffers/protobuf/releases/tag/v36.2), [Go generator release](https://github.com/protocolbuffers/protobuf-go/releases/tag/v1.36.12) and [gRPC generator release](https://github.com/grpc/grpc-go/releases/tag/cmd/protoc-gen-go-grpc/v1.6.2).

### Effective event spool exhaustion policy

Hunter startup and `show config --effective` share the setting and normalization for `hunter.events.spool.exhaustion_policy`. The report preserves the supplied spelling and its source. The effective values are `drop_oldest` and `drop_new`. An explicit empty string selects the existing `drop_oldest` default. The policy applies to reliable and memory-only event delivery for both live and offline input. Packet mode reports a null effective value. The hunter command, configuration report and resource packages passed under the race detector. German and Catalan translated all 6,772 current messages, and all three manual editions built. [Startup tests](../../cmd/hunt/common_config_test.go), [CLI tests](../../cmd/show/config_test.go) and [operator reference](../../cmd/show/README.md).

### Event and filter control writes during registration replacement

A versioned event stream retires on replacement even if the receiver is blocked sending acceptance, an acknowledgement, or a flow update. Event data already committed to the write-ahead log remains accepted. Retrying the same batch on the successor returns the acknowledgement without appending it again. The filter service also retires a subscriber blocked sending its confirmation header, initial snapshot or incremental update. The successor receives the current policy snapshot. [Blocked event and filter writes over mTLS](../../internal/pkg/processor/registration_control_send_test.go).

Sender ownership is enforced at both ends of a route. The hunter joins its previous sender and control workers before releasing the packet pass and stores. An upstream processor joins its packet, event and reliable proxy workers on route replacement. Tap stops its local source before closing stores. Receiver registration guards cover local admission, custody writes, receipt signing, replay first data and EOF. The negotiated generation distinguishes delayed requests; version-zero receivers first acquire an owner when the request arrives. [Hunter connection teardown](../../internal/pkg/hunter/connection/manager.go), [upstream worker lifetime](../../internal/pkg/processor/upstream/manager.go), [tap shutdown](../../internal/pkg/processor/processor_lifecycle.go), [event admission](#registration-ownership-on-ordinary-event-streams) and [packet handover](#packet-stream-registration-and-readiness).

The blocked-control, WAL retry and registration regressions passed five consecutive race-enabled runs. Full processor, direct and downstream registry, and filter manager race suites passed. The repository test target, CUDA build and vet matrix, and LI exclusion check also passed.

### Open telemetry accounting work

The legacy `raw_packets.replayed` field counts acknowledgements on a hunter and completed custody processing on a receiver. Raw spool loss ranges count discarded batch sequences. The sender now records packet-product counts at each new spool loss, while older losses retain their batch-record units. The hunter also distinguishes shutdown from forwarding-manager retirement. Several failures before RPC admission still increment only a mixed processing and delivery counter. [Terminal receiver counters](#terminal-reliable-packet-receiver-counters), [durable spool loss](#reliable-spool-loss-in-packet-products) and [forwarding discard causes](#forwarding-discard-causes).

### Terminal reliable packet receiver counters

A terminal processor also reports `committed_packet_products` at the store’s first durable acceptance of each data batch. The counter advances before signing or sending a receipt and before local processing checkpoints. A repeated batch advances the duplicate counter. Tests suppress a receipt, retry the same contents and hold the local processing checkpoint, including a retry through another authenticated central relay. Opening the store starts the new committed counter at zero. Version 1 peers that published only the earlier counters omit the optional `committed_packet_products` and `committed_saturated` fields. [Custody and restart tests](../../internal/pkg/processor/raw_custody_restart_test.go), [relayed retry](../../internal/pkg/processor/reliable_packets_test.go) and [CLI optional fields](../../internal/pkg/statusclient/raw_packet_receiver_test.go).

A processor with an open terminal custody store reports `processor_stats.raw_packets.receiver` through the management status RPC. The block identifies its version and counter epoch. It counts packet products after a successful local processing checkpoint, products in committed batches presented a second time, and observations earlier than the applicable capture-time high-water mark. Each counter saturates independently after overflow. The epoch survives a hunter reconnect and changes when the store reopens. Persisted custody and queue gauges retain their own lifetimes. [Receiver counters](../../internal/pkg/processor/raw_receiver_counters.go), [boundary and concurrent snapshot tests](../../internal/pkg/processor/raw_receiver_counters_test.go) and [restart tests](../../internal/pkg/processor/raw_custody_restart_test.go).

The processor creates these observations locally. A hunter continues to report its own sender-side acknowledgements. Hunter status and topology omit a receiver block supplied by a hunter. In `lc show status`, a supported receiver epoch makes zero counts and false saturation flags visible. A processor without terminal custody omits the block. Older management peers can read the legacy fields and forward the new metadata as unknown protobuf fields. [CLI projection](../../internal/pkg/statusclient/raw_packet_receiver.go), [role and availability tests](../../internal/pkg/statusclient/raw_packet_receiver_test.go) and [legacy wire test](../../api/gen/management/raw_packet_receiver_compatibility_test.go).

The end-to-end mTLS test sends two batches, reconnects the hunter and resubmits the first batch. The processor reports four newly committed products before the local processor runs. After its work settles, it reports four checkpointed products, three duplicate products and two late observations. The test checks the receiver epoch, legacy fields and the CLI JSON against the management response. [Receiver integration test](../../internal/pkg/processor/raw_receiver_status_integration_test.go).

The full repository test target passed with the committed event API. The receiver, registry, status client, remote capture, TUI, shared types and management API passed under the race detector. The role and CUDA build matrix, LI exclusion and all three manual builds passed. German and Catalan translated all 6,774 current messages. An earlier full-suite run hit a live startup cancellation while stopping an acknowledged hunter. The affected restart test passed three subsequent runs, and the full test target passed on retry.

### Graceful stop during live capture startup

A full-suite run reported incomplete delivery while a hunter was opening its live capture handles. The receiver had acknowledged the final packet batch, and the sender's spool held no pending records. The startup error path waited for a worker that the normal drain would cancel. A deterministic regression holds the capture provider open after shared policy setup, observes the signed receipt, requests shutdown and releases the provider. Before the fix, this exhausted the configured five-second drain budget and returned incomplete delivery. A graceful stop that interrupts live setup with cancellation alone now enters the normal drain. Offline completion and genuine setup errors continue through their existing paths. [Startup change](../../internal/pkg/hunter/hunter.go) and [regression](../../internal/pkg/hunter/startup_shutdown_test.go).

The new regression, the original grant/restart scenario in both control modes, finite EOF and corruption cases, and synchronous startup failure checks passed three times under the race detector. The full hunter race suite, repository tests, build and vet matrix including CUDA, and LI exclusion check passed.

### Effective raw packet spool limits

Hunter startup and `show config --effective` share validation for the six limits under `hunter.packets.spool`. For reliable packet delivery, live capture and file replay expose the same values. A zero age or byte budget is unlimited. A zero record size, read size, record count or loss-range count selects its storage default. The read-size default grows with the configured record size. Each row distinguishes a requested zero from its effective value and reports the source. Best-effort delivery leaves all six rows inactive and rejects explicit spool limits. Reliable raw delivery requires packet forwarding. [Shared resolver](../../internal/pkg/hunterconfig/packet_spool.go) and [operator reference](../../cmd/show/README.md).

The command tests compare all six rows to the checked startup candidate, exercise flag and environment precedence, and verify exact unsigned values, invalid configuration and exclusion of private fields. The focused hunter and show tests passed under the race detector and with the standalone role build tags. All three manual editions built, and the German and Catalan catalogs each covered all 6,776 current messages. [Startup regression](../../cmd/hunt/packet_spool_config_test.go) and [CLI regression](../../cmd/show/config_test.go).

### Forwarding discard causes

The hunter counts concrete forwarding products abandoned at the run's final publication cutoff or during final cleanup. It separately counts products abandoned when a forwarding manager retires. Queued batches transferred to a successor keep their existing ownership. Closing a retired manager twice or observing a later shutdown preserves its original cause. The source collector publishes both counts with its epoch and sticky saturation marker. [Manager and cutoff tests](../../internal/pkg/hunter/forwarding/pending_retirement_test.go), [final queue cleanup](../../internal/pkg/hunter/forwarding_payload_integration_test.go) and [saturation](../../internal/pkg/hunter/stats/retirement_test.go).

The processor retains the latest heartbeat separately from the historical snapshot in a received batch. Direct, relayed and reliable TLS tests use different counts in each snapshot and check status and topology. Native tap reports its shutdown count and omits the manager cause. A legacy reader can relay both optional fields without changing their presence. [Processor integration](../../internal/pkg/processor/packet_batch_reports_integration_test.go), [wire compatibility](../../api/gen/management/packet_discard_compatibility_test.go) and [operator guidance](../manual/src/part4-administration/operations.md).

If the peer cannot accept a selected packet representation, the sender
records a representation refusal before making an RPC. Verified ordinary
RADIUS filter withdrawal now contributes to selection-revalidation rejects.
That count also includes other ordinary revalidation failures, so it cannot
identify a particular revoked predicate on its own.
[Representation refusal tests](../../internal/pkg/hunter/forwarding/send_error_test.go)
and [queued RADIUS withdrawal](#queued-direct-radius-filter-withdrawal).

### Reliable spool loss in packet products

Spool exhaustion, oversized records, expiry and operator purge each have a durable packet-product count and a sticky overflow flag. The checkpoint that retires the records commits the counts. Legacy dropped records with unknown cardinality stay in `unmeasured_records`. File recovery reads each retained batch during its existing integrity check, allowing a subsequent expiry or purge to count those products exactly. A failed commit leaves the counts unchanged. Uncertain durability makes the measurement unavailable until reopen. [Store tests](../../internal/pkg/packetspool/loss_products_test.go), [purge failure and recovery](../../internal/pkg/packetspool/purge_test.go) and [upgrade behavior](../manual/src/part3-distributed/processor-failover.md#inspect-retained-custody).

After restart and successful transmission of signed purge coverage, the sender still reports its original packet count and store epoch. A processor retains the source's report in heartbeat status and topology. CLI JSON and per-hunter TUI views display independently measured zeroes and identify unavailable or saturated measurements. The terminal receiver reports its own custody observations. [Signed purge integration](../../internal/pkg/hunter/packet_purge_integration_test.go), [management RPC](../../internal/pkg/processor/raw_packet_status_rpc_test.go) and [legacy wire compatibility](../../api/gen/management/raw_packet_receiver_compatibility_test.go).

### Selection across publication and recovery

A regression held a fully parsed TCP SIP callback, installed a new selection rule on the same live hunter, then released the callback. The old message could match the new rule and install a call and media endpoint. The hunter now checks every supplied callback stamp against the active capture generation before running the matcher. A fresh message can still match. Already selected queue entries keep their individual predicate lifetimes, and a transport replacement can keep the capture generation. [Live callback regression](../../internal/pkg/hunter/retired_capture_boundary_test.go) and [forwarding boundary](../../internal/pkg/hunter/forwarding/manager.go).

The queue-evidence verification exercised final admission after flow pause, partially surviving IDs, full refusal after revocation, and transport replacement. Legacy memory and disk entries carrying only IDs cannot authorize delivery. A new transient disk owner drops earlier files. Reliable replay after restart and withdrawal retains the byte-identical signed evidence of the original admission. [Final queue admission](../../internal/pkg/hunter/forwarding/selection_revalidation_test.go), [legacy queue claims](../../internal/pkg/hunter/forwarding/legacy_selection_test.go), [disk recovery](../../internal/pkg/hunter/buffer/selection_sidecar_test.go) and [authenticated replay](../../internal/pkg/hunter/reliable_media_grants_integration_test.go).

Fourteen targeted regressions passed under the race detector across hunter, forwarding, buffer and native tap. They include DNS and TLS event messages crossing policy publication, reliable mail selection, native email and SIP framing at policy replacement, and recovery of both ordinary and authenticated evidence. [DNS packet boundaries](../../internal/pkg/hunter/dns_native_path_test.go), [mail publication](../../internal/pkg/hunter/mail_policy_publication_test.go) and [native TCP owner](../../internal/pkg/processor/source/tcp_policy_owner_test.go).

### Source and spool snapshot barriers

The hunter collector serializes a source snapshot against counter updates. Heartbeat and sealed-batch tests place observations on opposite sides of capture progress and retain the source epoch through route and buffer replacement. Native tap exercises the same causal relationship. Each snapshot owns its data. Reading a raw or event spool snapshot leaves custody and expiry untouched. A paused SIP replay still loses authority when its independent authorization clock expires. These regressions passed under the race detector. [Hunter heartbeat and sealing](../../internal/pkg/hunter/connection/counter_snapshot_test.go), [native tap](../../internal/pkg/processor/source/local_counters_test.go), [raw spool](../../internal/pkg/hunter/raw_packet_state_test.go), [event spool](../../internal/pkg/hunter/eventspool/loss_snapshot_test.go) and [replay authority](../../internal/pkg/hunter/replay_authorization_expiry_test.go).

### Completed message selection in SMTP event mode

The email command previously installed its native packet processor in event mode. That processor took custody of SMTP input before the event runtime could reconstruct the message. A finite CLI test on a nondefault port reproduced the missing processor log. The command now installs completed-message selection in event mode, checks the configured local content filters and the current remote email or IP alternatives, and bounds the optional body preview. Capture policy replacement retires the previous parser so later rules cannot match an earlier DATA prefix. The event spool binds to the dedicated selection profile. [Mode selection](../../cmd/hunt/email_config.go), [selector and policy tests](../../internal/pkg/hunter/smtp_event_selection_test.go) and [operator and upgrade guidance](../manual/src/part3-distributed/hunt.md#email-hunter-hunt-email).

With a real hunter command and mTLS processor, the matching split Subject reached the processor's SMTP log once. Separate transactions tested a local filter miss, a remote filter miss, missing server approval and text sent after STARTTLS. All five used the same configured server port. The processor received zero raw packets. The test passed three times under the race detector. [Command integration](../../cmd/hunt/smtp_events_integration_test.go).

The corresponding DNS and TLS tests select after reconstruction at each message split. HTTP tests cover separate request segments and coalesced owners. The native mail path retains a segmented transaction across reconnect and covers SMTP, POP3 and IMAP. POP3 and IMAP support packet mode. The independent packet/event parity matrix and full contributor attribution remain open. [DNS](../../internal/pkg/hunter/dns_native_path_test.go), [TLS](../../internal/pkg/hunter/tls_native_path_test.go), [HTTP](../../internal/pkg/http/hunter_processor_test.go) and [mail](../../internal/pkg/hunter/native_stream_reconnect_test.go).

### Replay scheduling and live correlation

File replay now expires SIP scheduling entries at the greatest observation time reached in that pass. The regression advances time with a BPF-excluded record, then presents a TCP continuation whose original timestamp is earlier. The expired flow stays out of the priority lane. [File replay regression](../../internal/pkg/capture/offline_observation_handoff_test.go).

The hunter now orders joined live-source reopens by generation and ties subsequent DNS and RADIUS evidence to the physical source epoch. A delayed callback or queued record from an old activation cannot seed the new detector after the wall clock moves backward. A failed RADIUS reset can be retried, and an identical boundary preserves accepted evidence. The original admitted identity remains available for delivery finalization following a denied reopen. Live RADIUS retention still uses packet timestamps, and live fragment expiry samples its own clock. [Capture manager](../../internal/pkg/hunter/capture/manager_test.go), [native DNS callbacks](../../internal/pkg/hunter/dns_capture_lifetime_test.go), [DNS](../../internal/pkg/dns/analyzer_boundary_test.go) and [RADIUS](../../internal/pkg/radius/capture_processor_test.go).

### Retained SIP and RTP selection across dialog reuse

The live VoIP hunter now pins pending media to the resolved endpoint and call lifetime seen at capture. A packet that already had selection evidence can inherit only the original surviving predicates. A packet awaiting its first signalling decision requires the same capture generation. The buffer accounts for the retained evidence before admission. Reusing a Call-ID and endpoint no longer transfers an unfinished dialog’s cached SIP decisions, packet bytes or filter IDs to its successor. [Pending media cases](../../internal/pkg/voip/buffered_rtp_hunter_test.go) and [reused-dialog regression](../../internal/pkg/voip/pending_dialog_reuse_test.go).

Race tests exercised ordinary TCP and UDP handoff, two-piece TCP framing across capture generations, delayed callbacks, replacement of pending RTP ownership both before and after media admission, and an independent direct match when media ownership is ambiguous. Native tap and SMS tests verified surviving original selection and withdrawal after publication. The reliable hunter grant tests separately verified original capture-time authorization and authenticated historical replay. [TCP and UDP handoff](../../internal/pkg/voip/local_selection_hunter.go), [native tap](../../internal/pkg/processor/source/local_phase2_test.go), [queued SMS](../../internal/pkg/processor/source/selection_revalidation_test.go) and [grant-backed replay](../../internal/pkg/hunter/reliable_media_grants_integration_test.go).

### Unfiltered selection interrupted while VoIP waits

The hunter integration test changes an actual empty policy from allow to deny and back to allow while SIP and early RTP are retained. With the previous implementation three records reached the sink. The corrected implementation delivers exactly the fresh SIP offer and fresh RTP packet, verified by their bytes, and releases the retained payload. The companion memory, disk overflow, event, SIP queue and reliable custody regressions exercise equivalent renewal, partial revocation, removal and re-addition, and replay under its original authority. [Unfiltered transition](../../internal/pkg/hunter/voip_unfiltered_lifetime_test.go), [ordinary queues](../../internal/pkg/hunter/queued_selection_test.go), [reliable mail](../../internal/pkg/hunter/mail_policy_publication_test.go) and [event policy replacement](../../internal/pkg/hunter/event_policy_reconnect_test.go).

### Registration and subscription policy order

The full command suite exposed an intermittent finite SMTP failure. Registration delivered two filters and started file replay. The subscription delivered the same filters in the opposite order, and the hunter tried to replace the capture policy during replay. The processor now orders its snapshots by filter ID. For ordinary application policies the hunter compares the full definition of each ID and the ordered BPF patterns. Signed snapshots retain their existing comparison. A deterministic regression reproduced the extra publication. Both filtering packages passed under the race detector, and the real SMTP command completed fifteen consecutive runs. [Hunter comparison](../../internal/pkg/hunter/filtering/application_policy_test.go), [processor snapshot](../../internal/pkg/processor/filtering/manager_test.go) and [SMTP command](../../cmd/hunt/smtp_events_integration_test.go).

### Best-effort batches refused before RPC

A hunter can select a batch whose original packet view, link type or replay provenance exceeds the connected peer's negotiated capabilities. The best-effort sender discards every product remaining in that batch before calling Send. The source records that count once in its existing mixed total and exposes the reason through the optional `forwarding_representation_refused_packet_products` field. Revalidation refusals earlier in the same batch have their own counter. An actual send error still describes an uncertain RPC outcome.

The [sender regression](../../internal/pkg/hunter/forwarding/send_error_test.go) exercises all three capability refusals in mixed batches. The [processor integration tests](../../internal/pkg/processor/packet_batch_reports_integration_test.go) check direct, relayed and native reports over the applicable paths, plus the independently timed heartbeat returned through status and topology. Older senders omit the field. A source with a best-effort sender can report zero. The processor and TUI preserve that distinction, including in received-batch reports.

### Ordinary filter continuity for learned media in native tap

A tap now preserves the original ordinary filter tokens when a learned media rule also matches the packet. At queue sealing and final local handoff, it projects only the original predicates still active. Removing and reusing an ID or adding a new overlapping filter no longer selects the queued bytes. A sibling filter whose lifetime continued retains its own ID. If learned candidates overflow or ordinary learned attribution disappears, only independently selected bytes may pass, with stale call attribution removed. Signed policy and proof validation still apply to protected observations.

The [local handoff regressions](../../internal/pkg/processor/source/learned_direct_selection_test.go) exercise matcher replacement, partial survival, and loss of ordinary learned attribution. [Candidate and protected-evidence tests](../../internal/pkg/processor/source/learned_capture_test.go) include an overflowing list, a matcher that cannot prove predicate continuity, and invalid protected evidence.

### Source counters across route and buffer replacement

A replaced forwarding manager inherits the hunter run's cumulative capture and packet-processing counters. The final native input-buffer sample includes the retired buffer tail. The processor's upstream routing retains the forwarding counters when it replaces its router. Durable raw and event spool owners reconstruct retained gauges across restart independently of the fresh runtime collector. Per-capture reassembly diagnostics still have their own activation identity.

A successful switch to another processor increments the hunter's connection-manager failover count. Same-endpoint reconnects leave it unchanged. The optional `failover_count_saturated` field distinguishes an exact maximum from an overflowed lower bound through processor status, topology, CLI JSON and the TUI. A legacy report omits the qualifier.

Regression coverage includes [hunter heartbeat and batch replacement](../../internal/pkg/hunter/connection/counter_snapshot_test.go), [native final-buffer accounting](../../internal/pkg/processor/source/local_counters_test.go), [upstream replacement](../../internal/pkg/processor/upstream/forwarding_counters_test.go), [raw custody restart](../../internal/pkg/hunter/reliable_packets_integration_test.go), [event spool recovery](../../internal/pkg/hunter/eventspool/status_age_test.go) and [cross-endpoint saturation](../../internal/pkg/hunter/connection/failover_test.go).

### Local time for live RADIUS and IP fragment retention

The live capture owner now supplies elapsed time to the IPv4 and IPv6 reassemblers on arrival and during idle cleanup. Packet scheduling and reassembly use the same live timeline. In finite replay, the existing per-pass record clock still controls expiry. The [fragment arrival test](../../internal/pkg/capture/fragment_namespace_test.go) delivers a pair of fragments with backwards physical timestamps immediately before and exactly at the local deadline. The [idle capture test](../../internal/pkg/hunter/capture/fragment_telemetry_test.go) holds the input open, advances the injected clock, and observes both retained datagrams expire without another record.

Live RADIUS request retention and suppression also use elapsed time, including progress with no packet timestamp. Physical times remain available for request attribution and ordering. Replaying a file cannot advance a live transaction. The [RADIUS clock tests](../../internal/pkg/radius/live_capture_time_test.go), [hunter transport replacement](../../internal/pkg/hunter/radius_capture_lifetime_test.go) and [native tap handoff](../../internal/pkg/processor/source/local_radius_test.go) exercise these boundaries.

### Local lifetime of queued learned media bindings

A byte-identical diagnostic rule can be removed and restored with the same visible binding ID, revision, source and validity interval. Its original uninterrupted lifetime still ended. The hunter and tap now retain a fixed-size digest of the store-issued local selection tokens for each queued candidate set. The final producer check requires the same lifetimes before the packet can rely on that learned selection. An independent surviving direct match can still pass. Protected evidence continues through its signed verification path.

The [hunter regression](../../internal/pkg/hunter/learned_binding_lifetime_test.go) exercises the memory and transient disk queues. [Native tap regressions](../../internal/pkg/processor/source/learned_capture_test.go) use the local handoff and check valid renewals, identical restoration and evidence withdrawal. The [sidecar test](../../internal/pkg/hunter/buffer/selection_sidecar_test.go) verifies local evidence ownership through the transient queue. The local token does not alter a packet's network representation or a signed custody record.

### Independent BPF clauses in file replay

Hunter and native tap file replay now compile each configured base restriction and managed BPF branch independently for the file's link type. Each program receives the same original bytes, captured length and wire length. A failed bounds check rejects that branch while allowing other alternatives to match. BPF decoding order within a single expression is preserved. With no filter, the reader can still forward a numeric link type without an available decoder.

[Cursor regressions](../../internal/pkg/capture/offline_predicate_test.go) exercise PCAP and PCAPNG. The [hunter and tap comparison](../../internal/pkg/processor/offline_capture_predicate_test.go) checks the hunter buffer and actual tap output file byte for byte. For separate VLAN/UDP and TCP rules, both admit tagged UDP and plain TCP. A local IPv4-only Ethernet restriction refuses tagged frames even when a managed rule matches the VLAN. These tests cover file replay. The live backend has separate kernel tests below.

The earlier live implementation passed one combined expression to libpcap. The VLAN decoder changed the offsets used by a later TCP clause. This admitted tagged TCP and could miss plain TCP. The live kernel implementation now preserves the original clause boundaries. [Live filtering evidence](#exact-kernel-filtering-on-live-hunter-and-tap-interfaces).

### Native tap DNS and RADIUS handoff between live handles

When live tap handles retire, the source advances the capture generation and clears retained DNS and RADIUS correlation. It binds the new state to the actual epoch reported by the replacement handles at readiness. A failed open leaves the source in the same gap until a retry succeeds. Identical active filters keep the existing capture. The generation fence also applies when a change to transport exclusions actually reopens the capture.

A [pipe-backed live capture regression](../../internal/pkg/processor/source/live_capture_boundary_test.go) covers delayed old RADIUS and DNS originals, equal and backwards times, and failed opens. A [dedicated DNS callback test](../../cmd/tap/dns_evidence_scope_test.go) completes a queued TCP DNS message from the retired capture after reopen. The old message cannot establish evidence in the replacement generation.

### Recheck call ownership for mixed learned media

The hunter previously kept a SIP Call-ID and inherited filter IDs on queued learned media when a second active call claimed the endpoint. The tap could also resolve call ownership from a different rule publication than the one supplying the original learned references. Both producers now require the captured and current owner to agree at handoff. Ambiguous media loses its call attribution while independently permitted packet observations retain their original identity.

The [hunter memory and disk queue regression](../../internal/pkg/hunter/learned_binding_lifetime_test.go) checks a newly competing call and an unrelated endpoint. The [native tap regression](../../internal/pkg/processor/source/learned_capture_test.go) changes the published rules between candidate selection and owner lookup, and again during final handoff. The assertions inspect the output attribution.

### Queued SIP and RTP across ordinary media rule replacement

An ordinary processor media rule can disappear and return with the same public ID, control session, call and revision. Previously the hunter released queued remote-only SIP in that case. Native tap released both the queued SIP message and the RTP packet. The final handoffs now compare the original local rule lifetime. A continuous renewal still releases the queued packet, even if a second equivalent rule has since appeared earlier in sort order. A SIP message selected independently by a surviving direct filter retains that filter ID when the remote rule is gone.

The [hunter test](../../internal/pkg/hunter/voip_local_selection_test.go) inspects the outgoing packet batch after replacing the installed rule. The [native tap test](../../cmd/tap/voip_rule_lifetime_test.go) compares original bytes and inherited filter IDs immediately before local consumption.

The same original-rule check applies when a packet also carries independent learned evidence. The [hunter memory and disk regression](../../internal/pkg/hunter/learned_binding_lifetime_test.go) adds a second placement for the same call after capture. The original call ID and inherited filter IDs survive while the original rule remains valid. A competing call still makes the attribution ambiguous.

With processor-managed media, native tap also carries the original direct SIP filter evidence through the TCP injection queue. The [injection tests](../../internal/pkg/processor/source/tcp_injection_selection_test.go) change filters before source admission, batch sealing and local consumption. They check remove/re-add, partial survival, a surviving remote dialog and source-authorized all-signalling output. Each output retains only the direct IDs present at capture that stayed valid.

The default live tap TCP path retains direct match evidence separately from the matching filters inherited from an earlier message on the same call. The [parser tests](../../internal/pkg/voip/sip_selection_retention_test.go) distinguish those alternatives. The [source handoff regressions](../../internal/pkg/processor/source/tcp_injection_selection_test.go) cover delayed injections, expiry, Call-ID reuse, partial filter withdrawal and SMS component selection. An independently surviving direct filter can release the message after the original call expires.


### Exact kernel filtering on live hunter and tap interfaces

A filtered live Linux hunter or native tap opens a named Ethernet or loopback socket with reception disabled. It compiles each independent clause for that interface and installs a single exact kernel program before enabling reception. All sources must finish preparation before activation. An unsupported provider, link type, filter combination or conflicting socket admission filter stops startup before reception on any prepared source. Active-source validation checks a proposed update without replacing the installed filter. [Linux packet socket semantics](https://man7.org/linux/man-pages/man7/packet.7.html).

The [live role test](../../internal/pkg/processor/live_capture_predicate_linux_test.go) creates a private Ethernet pair. Both the hunter queue and the native tap consumer receive the exact plain TCP and tagged UDP frames selected by `tcp` or `vlan and udp`. They exclude untagged UDP, tagged TCP and a frame with the wrong source MAC. An unsupported replacement fails before the publication callback, and both sources continue with the previous policy. The test also installs the first managed restriction on an already-running unrestricted hunter. A successful update on both roles then switches admission to plain UDP or tagged TCP. Distinct frame IDs and byte-for-byte comparison check that old-policy traffic and a frame with the wrong source MAC are excluded after the switch.

The same preparation barrier now supports the RTP eBPF installer. Both roles accept supported base and transport predicates, with the capture predicate evaluated before RTP admission. The kernel applies the smaller of the predicate's snapshot allowance and the media decision. An AF_PACKET regression receives 12 raw bytes for a 15-byte frame snapshot and 28 for a 32-byte snapshot when the outer VLAN tag is supplied as metadata. Initial startup with both a supported Ethernet interface and an unsupported device fails without delivering frames. The test covers `any` and also exercises the down IP-in-IP interface when the namespace provides it. [RTP installer barrier](../../internal/pkg/capture/admissionintegration/installer_linux_test.go), [kernel VLAN metadata](../../internal/pkg/capture/ebpfadmission/vlan_predicate_linux_test.go), [kernel snapshot limits](../../internal/pkg/capture/ebpfadmission/wire_snaplen_linux_test.go) and [both role entry points](../../internal/pkg/processor/live_capture_predicate_linux_test.go). The privileged kernel and command suite passed in the isolated container. Its optional performance measurement was disabled.

The [compiler tests](../../internal/pkg/bpfutil/live_predicate_test.go) compare combined and standalone decisions at each truncation point. The [kernel VLAN test](../../internal/pkg/bpfutil/raw_ethernet_linux_test.go) checks the frame view when the kernel supplies the outer tag separately. Independent [physical capture tests](../../internal/pkg/capture/kernel_capture_linux_test.go) verify exact packet bytes, captured length, wire length, interface index and timestamp, including snapshots ending inside an 802.1Q or 802.1ad tag. The [socket tests](../../third_party/gopacket/pcap/kernel_capture_linux_test.go) cover startup, loopback duplication, maximum snapshot length and blocked-read shutdown.

Packet admission leaves application selection to the ordinary filters. The [hunter application test](../../internal/pkg/hunter/application_policy_test.go), [HTTP matched-ID test](../../internal/pkg/hunter/http_selection_test.go) and [tap capture-admission tests](../../internal/pkg/processor/filtering/target_local_admission_test.go) exercise that distinction.

### Effective forwarding profiles and failover settings

For live and offline input, `lc show config --effective` identifies the requested forwarding mode and delivery profiles, their configuration sources and the normalized profile for the active mode. The inactive profile retains its request and source with a null effective value. The report describes the configuration before processor negotiation. [CLI tests](../../cmd/show/config_test.go).

The report also shows the four limits that control processor selection. A zero reconnect count advances to the next candidate immediately after disconnection. The connection deadline and the initial and maximum cooldowns are expressed in exact nanoseconds. The CLI checks defaults, YAML, environment overrides and an invalid cooldown range. Startup and diagnostics use the same resolver and diagnostics can inspect the limits without opening a connection or exposing processor addresses. [Resolver](../../internal/pkg/hunterconfig/failover.go), [flag precedence tests](../../internal/pkg/hunterconfig/resources_test.go) and [startup tests](../../cmd/hunt/failover_config_test.go).

### Offline fragment isolation and derived records

The finite PCAPNG reader previously combined a first fragment on one VLAN with a final fragment on another when the tuple and fragment ID matched. The [hunter and native tap regression](../../internal/pkg/capture/finite_fragment_consumers_test.go) interleaves two different payloads on one interface and checks the VLAN tag and exact UDP payload of each completed IPv4 and IPv6 datagram. The [reader tests](../../internal/pkg/capture/offline_multidomain_test.go) check the completing record ordinals, shared capacity across VLANs and release on a section change.

A VXLAN frame carrying an inner IP fragment could also yield bytes with a different link type and length while retaining the outer frame's physical locator. The hunter wire encoder rejected the inconsistent record. A fragmented IPv6 ESP continuation could change bytes while keeping the same length. The reader now checks link type and bytes when normalization supplies no original record or recipe. It labels changed output as derived and uses derived storage for indexed replay. The [capture adapter test](../../internal/pkg/pipeline/captureadapter/replay_fragment_view_test.go) verifies the wire representation, original link and length, processor PCAP bytes and timestamp, and a disk-backed reread. The [ESP regression](../../internal/pkg/capture/offline_source_integration_test.go) also checks the untouched continuation after its context expires.

The forwarding path still carries the source facts of a completed datagram's completing record. It lacks the full set of physical bytes, timestamps, lengths and record locators needed for a remote receiver to export every contributor.

The source-order capture normally publishes one decoded datagram for analysis. When local tap PCAP output requests original records, that datagram now carries the group accepted by IP reassembly. Indexed watch separately records validated contributor locators at fragment admission and reads them back at export. [Local fragment owners](../../internal/pkg/capture/fragment_originals.go) and [indexed contributor storage](../../internal/pkg/capture/offline_fragment_contributors_test.go).

### Preserve one physical VXLAN frame carrying an IPv4 fragment

A complete physical record can carry an IPv4 fragment through a single validated VXLAN tunnel. The hunter now retains that record and its extraction recipe. The existing packet view profile lets the receiver reproduce the inner Ethernet fragment for analysis and write the outer record to PCAP. A peer must negotiate profile 1 to accept the original-plus-recipe record. Reassembly across multiple physical records and stateful IPv6 ESP fragment rewrites still produce derived output. [Capture validation](../../internal/pkg/capture/normalize_view_test.go) and [wire, PCAP and indexed replay tests](../../internal/pkg/pipeline/captureadapter/replay_fragment_view_test.go).

The [hunter selection regression](../../internal/pkg/hunter/application_live_detector_test.go) compares the original selection behavior with both native capture and receiver replay. All three return the inner IP filter ID. Neither the outer endpoint nor a TLS ClientHello embedded in the fragment selects the packet. The [finite tap regression](../../internal/pkg/processor/finite_fragment_view_test.go) passes one tunneled fragment through the application filter and the processor, checks that the source and processor each counted one observation, and reads the original frame back from PCAP.

In watch file, the base and completed dataset revisions both display the original bytes and retain a recipe that reproduces the inner fragment. Both revisions export one PCAP record with the original bytes, link type, capture time and lengths. Before the capture change, the same file produced only the inner fragment in the detail view. [Detail and PCAP export regression](../../internal/pkg/tui/offline_packet_view_test.go).

### Best-effort drops before an RPC starts

The sender counts all products in a dequeued batch if it discards the batch because its stream is missing. If encoding or local validation fails, it counts the products that survived final selection. Peer format refusal, a failing RPC and a batch transferred to the next sender each follow their own path. The source records each pre-send drop once in its existing total. Both optional counters use the lifetime and saturation marker of the source collector. [Sender regressions](../../internal/pkg/hunter/forwarding/send_error_test.go) and [collector tests](../../internal/pkg/hunter/stats/best_effort_handoff_test.go).

Processor status and topology expose the heartbeat observation and the previously sealed batch observation separately. The transport tests check direct, relayed and reliable ingress and native tap, including the difference between a measured zero and an omitted field. JSON and remote views expose the two causes per source. [TLS integration test](../../internal/pkg/processor/packet_batch_reports_integration_test.go), [CLI JSON checks](../../internal/pkg/statusclient/stage_loss_telemetry_test.go) and [remote display checks](../../internal/pkg/tui/components/statistics_losses_test.go).

An older reader can round-trip both optional fields as unknown data. The custody test verifies the original signed receipt against the round-tripped batch and rejects changes to a count or its presence. [Wire compatibility](../../api/gen/management/packet_discard_compatibility_test.go) and [signed replay test](../../internal/pkg/packetreceipt/send_error_compatibility_test.go).

### Share fragment capacity and preserve reader expiry clocks

Previously, opening another live observation domain or file reader gave IPv4 reassembly another full allowance. All owners in a live producer or a single offline pass now draw from the same configured datagram, fragment and payload limits. Each owner still assembles only its own fragments. At capacity, the producer refuses the incoming work and records the exhausted limit. Completion or retirement frees the owner’s reservations for reuse. The effective configuration report identifies the shared limits and the separate fragment count allowed per datagram. [Concurrent capacity tests](../../internal/pkg/capture/defrag_test.go), [live capture and telemetry tests](../../internal/pkg/capture/admission_scope_test.go) and [configuration report checks](../../cmd/show/reconstruction_config_test.go).

In a timestamp-ordered merge, priming a file with a later timestamp previously expired an incomplete datagram in an earlier file. The regression produced two packets where the input contained three after reassembly. Each reader now advances its own expiry clock for both IP families. In source-order replay, a filtered record still advances the pass clock for subsequent arguments. The tests also cover simultaneous file admission, section rollover, cancellation and zero outstanding reservations at the end of a pass. [Offline replay tests](../../internal/pkg/capture/offline_fragment_pool_test.go) and [IPv6 section clock and capacity tests](../../internal/pkg/capture/ipv6_budget_test.go).

### Effective ESP decoding settings

Previously, `show config --effective` could succeed with an ICV size of seven bytes, although every hunter command rejected it before startup. The report now uses the same strict setting resolution as the hunter. Explicit ESP-NULL decoding takes precedence over heuristic decoding. The report preserves the requested value and source for the inactive heuristic. Both modes use the ICV size, including an explicit zero or automatic detection. With both modes disabled, the effective size is null. [Shared resolver](../../internal/pkg/hunterconfig/esp.go) and [live and offline CLI regressions](../../cmd/show/esp_config_test.go).

### Reliable packet products at the final shutdown cutoff

A reliable hunter previously discarded a sealed batch without recording how many products the final publication cutoff refused. The regression admits one product before the cutoff, then ends publication after selection has rejected one of three further products. The two survivors increment the shutdown count. The first product keeps its original spool sequence, all three later reservations are released, and the receiver owes no receipt for the discarded work. The test exercises both deadline expiry and explicit abort. [Reliable producer and spool regression](../../internal/pkg/hunter/raw_destination_refusals_test.go) and [source counter saturation checks](../../internal/pkg/hunter/stats/retirement_test.go).

### Physical fragment records in indexed export and nested tunnel replay

The indexed reader tracks the source locations of admitted IPv4 and IPv6 fragments in physical arrival order, including a single IPv6 atomic fragment. Retransmissions that add no fragment slot add no export record. Ending a file or discarding incomplete state releases its descriptors. The tests read the original PCAPNG bytes and check physical ordinals, capture and wire lengths, interface and timestamp, including when fragment offsets arrive out of order. [Reassembly ownership tests](../../internal/pkg/capture/offline_fragment_contributors_test.go).

Each selected reassembled row exports its physical records. Packet detail continues to decode the assembled datagram. Tests compare exported bytes and timestamps with the source for filtered and marked rows in both the base and completed datasets. A changed source fails export and preserves the existing destination. Multi-page descriptor lists retain physical order, source ownership and digest validation. [Watch file export tests](../../internal/pkg/tui/offline_fragment_export_test.go) and [descriptor storage checks](../../internal/pkg/offline/fragment_contributors_test.go).

For a single complete capture record, the existing packet view profile can reproduce an IPv4 fragment after multiple validated tunnel steps ending in VXLAN extraction. Native capture and receiver replay select on the inner view, while the processor writes the original outer frame. The supported depth is 16 steps. The normalizer now validates the fragment at that boundary too. Full-frame forwarding for datagrams assembled from several inputs still requires a representation for multiple physical records. [Capture depth and payload ownership tests](../../internal/pkg/capture/normalize_view_test.go), [hunter selection](../../internal/pkg/hunter/application_live_detector_test.go), [wire and indexed replay](../../internal/pkg/pipeline/captureadapter/replay_fragment_view_test.go) and [native tap PCAP](../../internal/pkg/processor/finite_fragment_view_test.go).

### Link headers on reassembled datagrams

Previously, rebuilding an Ethernet datagram with two VLAN tags retained just one tag. On loopback input the rebuilt bytes began with IP while the record still declared a loopback link type. Both cases could hide the transport payload from analysis. The shared builder now checks the original outer framing and copies the completing frame’s link headers before the rebuilt IP layer. Tests cover both IP families, both loopback byte orders and stacked VLANs through the capture loop and the file reader. They check decoded UDP bytes, timestamps and full captured lengths, including a frame larger than 65,535 bytes. [Reassembly framing regressions](../../internal/pkg/capture/fragment_link_rebuild_test.go).

### Hunter DNS notices from a processor command

When both DNS notice switches are omitted, a hunter can use a configured processor command to enable detection. Previously, a YAML boolean `false` in the command field became the nonempty string `"false"` and enabled notices. A YAML list could silently disable them. The hunter now requires a string when it reaches this fallback. A nonempty string enables notices. An empty or absent command uses the profile default. Either explicit DNS switch still takes precedence, including an explicit `false`. Startup tests check the error before debug or store initialization and verify that it omits the command value. [Resolution tests](../../cmd/hunt/owned_boolean_config_test.go) and [command startup tests](../../cmd/hunt/analysis_boolean_preflight_test.go).

### Durable custody across restart and uncertain writes

The raw sender retires a payload only after verifying a signed receipt for the offered identity, sequence and digest. Loss receipts must match the exact ranges and generation offered on the stream. If the processor commits a payload and the receipt is lost, a retry recovers the same custody record. Tests reopen the store, try stale receipts, replay a committed packet and deny a competing owner while a commit is blocked. [Sender receipt checks](../../internal/pkg/hunter/packetforwarding/control_atomicity_test.go), [signed receipts over mTLS](../../internal/pkg/hunter/packetforwarding/retained_signer_integration_test.go), [processor restart](../../internal/pkg/processor/raw_custody_restart_test.go) and [ownership during shutdown](../../internal/pkg/hunter/shutdown_spool_commit_integration_test.go).

Reliable events use a session-scoped cumulative acknowledgment for a committed prefix. Sparse loss carriers retain their exact identity and content across restart. An uncertain write fences further mutation until recovery. Tests exercise both producer and receiver ownership, including a lost acknowledgment for a destination-bound offer. [Producer uncertainty and recovery](../../internal/pkg/hunter/eventspool/durability_test.go), [destination-bound acknowledgments](../../internal/pkg/hunter/eventspool/destination_test.go) and [receiver loss receipts](../../internal/pkg/processor/event_loss_store_test.go).

The LI journal tests kill a subprocess before and after sync and reopen the directory. Both journal formats recover committed obligations before purge, and the production journal checks ownership before retirement. Best-effort disk overflow has a separate process-local lifetime. [Journal crash boundaries](../../internal/pkg/li/delivery/journal_crash_test.go), [production journal recovery and retirement](../../internal/pkg/li/delivery/journal_segment_production_test.go) and [best-effort overflow ownership](../../internal/pkg/hunter/buffer/selection_sidecar_test.go).

### Live fragment expiry across an idle sweep

An idle sweep now advances the IPv4 expiry clock even when its pool is empty. A worker that sampled time before the sweep and acquired the pool afterward starts from the current high-water time. A regression exercises this ordering for both IP families, completes the datagram one nanosecond before its deadline and checks expiration at the deadline. File replay retains its independent reader clocks. [Live fragment expiry test](../../internal/pkg/capture/fragment_namespace_test.go) and [IPv4 expiry implementation](../../internal/pkg/capture/defrag.go).

### Effective protocol detector capacities

The hunter startup check and local configuration report use the same resolver for the maximum number of flows, cache entries and SIP IP pairs. Live and offline reports retain the requested counts, effective counts and configuration sources. A malformed capacity fails before any JSON is emitted. Tests exercise three independent values, a canonical environment override of a malformed YAML value, and invalid zero capacity. [CLI report tests](../../cmd/show/config_test.go), [startup rejection](../../cmd/hunt/detector_config_test.go) and [detector factory and capacity checks](../../internal/pkg/detector/config_test.go).

### Live capture settings at handle activation

The hunter snapshots its configured kernel buffer size and passes it to each live handle, including a handle prepared for exact kernel filtering. This keeps startup diagnostics and receiver setup on the same configuration when process-global values differ. The Linux regression opens both backends in an isolated network namespace. It verifies a 4 MiB libpcap ring and the socket receive buffer corresponding to a 32 KiB request. Linux reports twice that request through `SO_RCVBUF`. The configuration report shows configured bytes. [Live interface and socket tests](../../internal/pkg/capture/pcaptypes/kernel_buffer_linux_test.go) and [checked request tests](../../internal/pkg/capture/pcaptypes/kernel_buffer_test.go).

The canonical variables for these two settings are `LIPPYCAT_PROMISCUOUS` and `LIPPYCAT_PCAP_BUFFER_SIZE`. The unprefixed spellings do not select a live setting or cause a file replay conflict. An explicit canonical live option still conflicts with file input. The existing `PCAP_TIMEOUT_MS` read-timeout alias retains its documented behavior. [Hunter startup and file selection](../../cmd/hunt/offline_config_test.go) and [effective configuration](../../cmd/show/config_test.go).

### Ambiguous RTP with an independent IP match

Two SIP dialogs with different Call-IDs and matching SIP identities advertise the same media endpoint. A finite capture passes through the VoIP hunter command over mTLS to a processor. With a direct IP rule on the media peer, the processor receives the RTP packet once, with the direct rule ID and no Call-ID. With only the SIP identity rules, it receives both SIP records and no RTP. The processor subscription and output PCAP preserve the expected bytes and timestamps. The final heartbeat records one ambiguous attribution and zero unresolved attributions in each run. [End-to-end test](../../cmd/hunt/voip_ambiguous_media_integration_test.go).

### Live hunter clocks at native protocol boundaries

Native DNS, TLS and VoIP pass factories take the hunter’s live observation clock. Tests move only that clock, advance DNS and TLS maintenance, and check an ordinary and a scoped VoIP call immediately before and at expiration. The call still records its original capture time. The SIP TCP assembler uses that clock too, so a partial INVITE cannot outlive the idle deadline for reassembly. [Native pass regressions](../../cmd/hunt/capture_protocol_pass_test.go) and [split INVITE regression](../../cmd/hunt/voip_capture_test.go).

The HTTP and mail processors use the same elapsed-time source for retention and keep their periodic wakeups independent. Tests check a split HTTP request at the idle boundary with backward packet timestamps, and SMTP, POP3 and IMAP session expiry through the command’s native mail factory. File replay retains its per-pass clock. [HTTP factory](../../cmd/hunt/http_config_test.go), [HTTP split-request boundary](../../internal/pkg/http/hunter_retention_clock_test.go) and [mail pass regression](../../cmd/hunt/email_retention_clock_test.go).

The live event runtime uses elapsed time from the hunter when anchoring and sweeping idle connections and DNS query evidence. With a physically timed DNS query in the event runtime, advancing the injected live clock by an hour now expires that query on the next ordinary tick, without a second packet. This regression runs in both the specialized hunter build and the complete build. The clock for an event’s missing-timestamp fallback remains independent. [Hunter event pipeline regression](../../internal/pkg/hunter/dns_event_recovery_test.go) and [live and replay clock tests](../../internal/pkg/eventanalysis/clock_domain_test.go).

### Live TCP event reassembly across a hardware clock jump

A live hunter feeds an SMTP exchange to the processor over mTLS. Between the message body and its terminator, a datagram from another flow advances the hardware timestamp by 24 hours. The processor receives one approved message bearing the terminator’s capture timestamp. Without the hunter’s elapsed-time retention, the processor receives zero completed messages. The same fixture checks that SMTP DATA still requires server approval. [Hunter-to-processor regression](../../internal/pkg/hunter/smtp_event_path_test.go).

A second test advances elapsed time to the configured idle deadline and checks that late bytes cannot finish the expired generation. A mixed-input test uses identical TCP endpoints and source facts for native live capture, transported packets and replay. Each stream gets its own parser, flow UID and connection summary, and the replayed stream can finish after both live streams expire. The streams share the existing assembler capacity. Connection-summary expiry outside TCP reassembly remains a separate clock owner. [Runtime regressions](../../internal/pkg/eventanalysis/smtp_idle_expiry_test.go).

### Live native protocol clocks on tap

Tap’s event runtime can start when the processor opens its structured logs or later when a sink subscribes. Both paths bind the local source’s clock before packet processing. A pipe-backed capture passes a split SMTP message through the local source and native processor. Its event retains the final byte’s capture timestamp one nanosecond before the idle deadline, even after a physical timestamp jump of 24 hours on another flow. At the deadline the partial message expires. The same bytes arriving over the processor’s transported-packet path retain the sending capture timeline. [Local processor integration](../../internal/pkg/processor/native_live_event_clock_test.go).

Native DNS, TLS and mail tests feed incomplete records through a live tap source while hardware timestamps move backward. Advancing only the source clock expires the retained records. The HTTP test checks whether the completed Host match publishes the original request, and the SIP test splits an INVITE across the source idle deadline. Each of the five stale-input cases fails when its former clock wiring is restored. [Native capture and SIP tests](../../cmd/tap/native_live_clock_test.go).

### Effective hunter transport settings

The effective report covers 66 settings. Tests exercise explicit false, omitted and empty environment values, YAML, CLI precedence, and rejection of conflicting settings for profiles requiring verified mutual TLS. Startup tests also set dotted environment names and verify that only the documented overrides change those transport settings. [Report cases](../../cmd/show/config_test.go) and [hunter startup cases](../../cmd/hunt/security_config_test.go).

### Event capture queue retirement at the processor

An mTLS integration checks status and topology before and after failover and restart. Two inputs dequeued while the destination is blocked produce two retirements and zero legacy drops. After restart, a stale input and a current blocked input produce two retirements and one legacy drop. Receiver custody is unchanged. [Failover integration](../../internal/pkg/hunter/event_destination_failover_integration_test.go) and [snapshot consistency](../../internal/pkg/hunter/stats/capture_retirement_test.go).

### Negotiated media and endpoint reuse in packet replay

A shared finite capture exercises forked provisional responses, PRACK, a late offer answered by ACK, UPDATE, re-INVITE and endpoint reuse after expiry. The hunter integration checks original bytes and timestamps in the processor subscription and PCAP, and checks filter attribution in the subscription. Local tap writes the expected original packets, including the successor’s RTP. Registry tests preserve competing active owners and access to the old endpoints for finalization. Event-path coverage remains open. [Hunter](../../cmd/hunt/voip_negotiation_replay_test.go), [tap](../../cmd/tap/voip_negotiation_replay_test.go) and [registry](../../internal/pkg/callregistry/media_resolution_test.go).

### Live clocks for connection summaries and flow UIDs

TCP, UDP, ICMPv4 and ICMPv6 connection summaries use local elapsed time for idle expiry on lookup and sweep. Transported packets advance a separate clock, and each replay pass has its own timeline. The trackers share capacity. Regressions cover identical endpoints from different inputs, identity reuse after summary eviction and expiration exactly at the deadline. The local processor observes the TCP packet counts, physical timestamp span and the UID shared with the completed SMTP message after a 24-hour hardware clock jump. [Four-protocol runtime tests](../../internal/pkg/eventanalysis/live_flow_retention_test.go) and [native processor integration](../../internal/pkg/processor/native_live_event_clock_test.go).

### Runtime owners of new hunter settings

The command contract grew from 62 to 85 shared hunter flags. The 23 additions control finite file input (9), SIP scheduling (5), shutdown deadlines (2), SLOW sampling (1), snapshot length (1), API-key transport (1), event destinations and access (3), and raw packet destination access (1). Five protocol-specific flags were added, two for DNS and three for HTTP. Both packet and event configurations exercise the DNS and HTTP limits. The existing RADIUS and CUDA flag sets gained no options. [Command inventory](../../cmd/hunt/cli_contract_test.go), [DNS resource projection](../../cmd/hunt/dns_config_test.go) and [HTTP resource projection](../../cmd/hunt/http_config_test.go).

Ten configuration-only limits also reach runtime owners. The capture and forwarding payload limits allocate separate pools. Five IPv6 limits govern fragment admission and expiry. Two SIP limits bound retained payload and metadata, and the event reassembly byte limit bounds analysis state. The indexed file reader enforces the temporary storage limit. Source-order streaming needs no temporary store. An explicit request for the unsupported pattern buffer fails before capture. [Payload pools](../../internal/pkg/hunter/hunter.go), [IPv6 defragmentation](../../internal/pkg/capture/ipv6defrag.go), [SIP capture](../../cmd/hunt/voip_capture.go), [event analysis](../../internal/pkg/eventanalysis/runtime.go) and [pattern buffer rejection](../../cmd/hunt/pattern_config_test.go).

This audit closes the item for introducing settings with their runtime owners. Verification of every input source and full effective-configuration reporting have separate checklist items.

### Selected RTP in local connection logs

RTP could appear in the output PCAP while its connection summary was absent. The native VoIP annotation now retains the captured UDP addresses and ports that the event runtime validates. The tap command checks its PCAP and JSON connection log against the same selected frames across early and late offers, renegotiation and endpoint reuse after idle expiry. The log checks physical first time and duration, both packet and IP byte counts, a separate UID per connection, and filtered partial coverage. [Tap command](../../cmd/tap/voip_negotiation_replay_test.go) and [native RTP metadata](../../internal/pkg/voip/processor/rtp_detector_test.go).

### Strict hunter TCP SIP stream limits

The flag rejects malformed text before conversion. The documented environment variable overrides the selected file, and an explicit flag zero overrides both. Invalid settings are rejected before startup and the resolved positive capacity reaches the factory that admits streams. [Command and factory regressions](../../cmd/hunt/tcp_stream_limit_test.go).

### Negotiated UDP VoIP at the event receiver

A real `hunt voip --udp-only --forward-mode events` replay sends connection events over mTLS for the same original frames checked in packet mode. The receiver observes physical timestamps, direction, filtered scope, per-direction packet and IP byte counts, and distinct UIDs after an endpoint’s idle expiry. It receives zero raw packets. With two dialogs sharing an endpoint, the media flow is absent with SIP identity filters alone. Adding a matching IP filter admits exactly one media packet in the connection summary. Local tap checks the corresponding PCAP and `conn.log` for both filter choices. [Negotiation at the processor](../../cmd/hunt/voip_negotiation_replay_test.go), [ambiguous RTP at the processor](../../cmd/hunt/voip_ambiguous_media_integration_test.go) and [tap command output](../../cmd/tap/voip_negotiation_replay_test.go).

On file replay, each input settles before the next can advance capture time or supply a new media owner. A 24-hour jump in the fixture detects a later call authorizing earlier traffic. Live policy replacement joins accepted SIP callbacks before rotating the event producer. [Live publication boundary](../../internal/pkg/hunter/voip_event_policy_drain_test.go) and [scoped native publication](../../cmd/hunt/voip_capture_test.go).

At final use, a withdrawn and recreated rule, retired source, blocked destination or canceled callback prevents observation. Event-spool recovery distinguishes generic analysis from dedicated VoIP selection and tracks changes to native selection settings. Identical settings permit recovery of pending work. [Final-use checks](../../internal/pkg/hunter/voip_event_selection_test.go) and [recovery cases](../../internal/pkg/hunter/event_policy_recovery_test.go).

The hunter CLI tests check all seven help pages, flag defaults and bindings in the hunter and complete builds, each with and without CUDA. The CUDA builds add the three GPU flags. The VoIP help in every variant describes the UDP requirement. [Command contract](../../cmd/hunt/cli_contract_test.go).

### SIP priority across capture interfaces and encapsulation

Two inputs with the same TCP endpoints previously shared promotion and regular-lane ordering even when their interfaces, VLAN tag order or VXLAN identifiers differed. The buffer now derives both decisions from the same checked capture path and bidirectional TCP tuple. An explicit observation domain still groups mirrored interfaces on that path. Conflicting source stamps or encapsulation evidence prevent the packet from establishing reusable scheduling state. Tests check both lanes, reverse-direction continuations, predecessor ordering and a three-record Ethernet PCAP. External timestamp ordering also restores a stripped VXLAN path from the retained original and its recipe. In that replay, only a continuation on VNI 7 inherits VNI 7’s promotion and a SIP start on VNI 8 waits behind its own predecessor. [Queue and replay tests](../../internal/pkg/capture/sip_priority_path_test.go) and [mirror-domain tests](../../internal/pkg/capture/sip_priority_buffer_test.go).

### Local clocks for DNS event correlation and notices

Native live queries expire and tunneling notices become eligible to repeat on the installed elapsed-time clock. A hardware timestamp jump on another flow leaves a local query and its notice history intact. Transported and replay observations still advance on their respective timelines. All inputs share the existing entry and byte limits. The tap regression observes a matching response with a physical RTT of 37 ms. A TCP connection replacement retires its own generation. For the live hunter profiles affected by this change, pending records retain their original policy fingerprint and an empty spool can start a new session. [Tap observations](../../internal/pkg/processor/native_dns_event_clock_test.go), [capacity and TCP tests](../../internal/pkg/eventanalysis/dns_live_clock_test.go) and [spool recovery](../../internal/pkg/hunter/event_policy_recovery_test.go).

### Replay retirement before protocol processing

A finite hunter may dequeue an original while callbacks from the preceding input still need to finish. A failure at that boundary retires the dequeued product before analysis. Raw batches and the event hunter's final heartbeat carry that retirement in the existing source counter. The mTLS fixture checks status and topology for one retirement at preparation or clock commit, and measured zero when publication fails after processing. A separate counter covers selected reliable packet products refused by destination policy before staging. [Accepted-prefix raw batches](../../internal/pkg/hunter/forwarding/native_replay_observation_test.go), [event receiver observations](../../internal/pkg/hunter/offline_events_integration_test.go) and [destination policy counters](#reliable-raw-destination-policy-refusal-diagnostics).

### GPU selection and processor failover configuration sources

Hunter and tap read the three role-specific VoIP filter environment variables on ordinary and CUDA builds. The CUDA flags parse batch counts as unsigned decimal text, so `010` selects ten. Explicit false and zero override file settings. The command tests cover the CPU-SIMD selection, unsupported protocol roles and invalid settings before startup. The hunter accepts only the documented environment names for the scalar or ordered processor destinations and the four failover controls. A process environment containing only undocumented aliases cannot supply a missing destination. [Both roles and configuration layers](../../internal/pkg/cmdutil/gpu_selection_test.go), [hunter runtime selection](../../cmd/hunt/gpu_config_test.go) and [failover preflight](../../cmd/hunt/failover_config_test.go).

Live and offline effective reports use the same GPU validation and startup
projection as the hunter. They identify the winning source for each setting
and distinguish dedicated VoIP enablement from the requested value. An
explicit batch count of zero stays zero. An ordinary build without explicitly
selected settings leaves the backend and batch size inactive. The CUDA
build supplies its static defaults when the matcher is enabled. Both report
device availability as unavailable when showing active startup arguments.
Other protocols reject explicit GPU settings. The regressions exercise the
ordinary and CUDA reports without opening a device. All three CUDA build
and vet partitions passed, and the acceleration package ran on a CUDA device.
[Effective report tests](../../cmd/show/gpu_config_test.go),
[hunter startup tests](../../cmd/hunt/gpu_config_test.go) and
[command reference](../../cmd/show/README.md).

### Hunter batch queue construction

Hunter startup creates the forwarding channel before inspecting replay files
or opening the packet spool. A size that Go cannot represent returns an error
naming `hunter.batch_queue_size`. The static effective report shows the
resolved capacity in batches. The regression verifies the early failure for
both finite input and reliable packet setup, plus normal channel construction
and a size that overflows the runtime's allocation arithmetic.
[Hunter resource tests](../../internal/pkg/hunter/resources_test.go) and
[configuration diagnostics](../../cmd/show/README.md).

### Integrated activation, recovery and shutdown checks

A hunter stopped during capture activation drains its acknowledged prefix. A full native output queue fences a concurrent policy replacement. Two inputs with colliding call identifiers produce separate processor output. A finite tap with a one-record budget drains four originals through the processor into its PCAP. [Startup and shutdown](../../internal/pkg/hunter/startup_shutdown_test.go), [policy replacement](../../internal/pkg/hunter/finite_policy_backpressure_integration_test.go), [scoped processor output](../../internal/pkg/processor/live_output_scope_test.go) and [bounded tap output](../../cmd/tap/forwarding_payload_integration_test.go).

Over real TLS, recovered raw custody requires a pinned signing key and canonical control. A blocked spool commit retains ownership through the configured shutdown boundary. The LI journal tests kill and reopen a subprocess at three persistence boundaries. These fixtures passed alongside the live hunter/tap kernel filter tests on isolated interfaces. Qualification across every applicable protocol, delivery profile and failover route remains open. [Signed control and restart](../../internal/pkg/hunter/packetforwarding/retained_signer_integration_test.go), [blocked commit](../../internal/pkg/hunter/shutdown_spool_commit_integration_test.go), [journal crash recovery](../../internal/pkg/li/delivery/journal_segment_production_test.go) and [live filter installation and replacement](../../internal/pkg/processor/live_capture_predicate_linux_test.go).

### Capture input byte limits at command startup

Hunter and tap accept `--capture-payload-bytes` across their protocol commands. The flag overrides the environment and selected file and rejects zero, malformed counts and overflow before startup. The hunter configuration report exposes `regular_input_payload_limit_bytes` on the capture-input row for both live and offline capture. For total budgets of 1, 7 and 18,446,744,073,709,551,615 bytes the regular lane receives 0, 5 and 13,835,058,055,282,163,711 bytes respectively. The report and the live admission pool use the same calculation. [Hunter command](../../cmd/hunt/capture_payload_config_test.go), [tap command](../../cmd/tap/capture_payload_config_test.go), [effective report tests](../../cmd/show/config_test.go) and [input budget enforcement](../../internal/pkg/capture/packet_buffer_payload.go).

Eight hunter resource counts now ignore undocumented dotted environment variables. With `HUNTER.BATCH_SIZE=79` present, the real CLI reports the default 64, a selected file value of 73 or the canonical environment value 83 according to the supplied inputs. The same resolution covers capture snaplen, regular and SIP capacities, batch timeout and queue capacity, the SLOW interval and disk capacity. [Startup resolution](../../cmd/hunt/resource_config_test.go) and [effective source diagnostics](../../cmd/show/config_test.go).

### Role builds and manual verification

The all-tag suite and the LI suite passed via `make test`. The build matrix compiled and vetted the ordinary and LI role combinations and compiled the CUDA variants with the native kernels. The CUDA device tests skipped because this host exposed no CUDA device. `make verify-no-li` passed. Focused race runs covered queue ownership, replay retirement, DNS clocks and spool recovery. The sniff and watch regressions exercised their shared DNS and capture paths. Actual hunter/processor and local tap output agreed on the negotiated connection and ambiguous-media fixtures. [Shared sniff processing](../../cmd/sniff/structured_logs_test.go), [watch capture settings](../../cmd/watch/config_test.go), [hunter receiver](../../cmd/hunt/voip_negotiation_replay_test.go) and [tap output](../../cmd/tap/voip_negotiation_replay_test.go).

`make manual-check` reported all 6,826 current messages translated in Catalan and German. `make manual` built the English, Catalan and German editions and verified the cross-edition links and chapter structure. The rendered configuration and administration chapters expose both the capture budget flag and the computed regular-lane allowance. [Command reference](../manual/src/appendices/command-reference.md) and [configuration diagnostics](../manual/src/part4-administration/cli-admin.md).

### Source clocks for DHCP, NTP and inventory

A tap processor received identical DHCP and NTP request keys on three inputs: its live source, a transported packet batch and a file. Advancing the transported and file inputs by 24 hours expired their requests. The local requests still matched one nanosecond before the elapsed-time deadline. Replies physically preceding the requests did not match, and at the exact deadline both local associations had expired. The delivered events retained their physical timestamps and distinct event IDs. [Processor ingress tests](../../internal/pkg/processor/native_network_event_clock_test.go), [DHCP request lifetimes](../../internal/pkg/dhcp/clock_domain_test.go) and [NTP request lifetimes](../../internal/pkg/ntp/clock_domain_test.go).

The same processor observed two hosts and one service from a qualifying NTP exchange. Repeated evidence stayed suppressed until the local retention deadline, even when another input advanced. The inventory events carry the physical flow start. TCP completion and UDP request evidence use the local clock for retention, and live, transported and replay observations still compete for the configured capacity. [TCP and UDP runtime evidence](../../internal/pkg/eventanalysis/inventory_live_clock_test.go), [shared inventory bounds](../../internal/pkg/inventory/clock_domain_test.go) and [UDP request expiry](../../internal/pkg/conntrack/inventory_observed_time_test.go).

### Expiry of ESP decoding context

A live capture activation owns the cache that maps a validated ESP security parameter index to its inner protocol. Both that cache and the initial IPv6 fragment context use the installed source clock. A continuation can use the SPI association one nanosecond before its five-minute deadline. At equality the original ESP frame passes through without borrowing the earlier TCP interpretation. A new capture activation starts with empty context. The same test exercises the shared reader for classic PCAP using file time. [Reader and scoped capture regressions](../../internal/pkg/capture/esp_retention_clock_test.go) and [activation isolation and reclamation](../../internal/pkg/capture/admission_scope_test.go).

The finite file runner also advances expiry on records excluded by its capture filter. In the regression, an excluded record reaches the five-minute SPI or 30-second fragment deadline. A subsequent record carrying an earlier physical timestamp retains its original bytes. [Finite PCAP tests](../../internal/pkg/capture/offline_source_integration_test.go).

### Local RADIUS and provisional SIP proof expiry

Tap RADIUS request correlation uses the installed live source clock by default. An explicit correlation clock takes precedence. Tests drive a request and response through the local source, check expiry at equality and verify that a source cannot replace the clock after observing its first packet. [Local RADIUS tests](../../internal/pkg/processor/source/local_radius_test.go).

Hunter and tap use their live source clock for parsed SDP awaiting confirmation. A hunter fixture checks whether an offer can admit a media endpoint immediately before and at expiry. A tap fixture makes the same check for a reliable provisional response and PRACK while the packet timestamp jumps 24 hours. Periodic cleanup uses the same clock as packet processing. A separate receipt deadline still protects retired call lifetimes from reuse. [Hunter offer](../../cmd/hunt/voip_admission_test.go), [tap provisional exchange](../../cmd/tap/voip_admission_test.go), [periodic cleanup](../../internal/pkg/capture/admissionintegration/proof_clock_test.go) and [receipt-clock regression](../../internal/pkg/voip/admission/reliable_clock_test.go).

### File replay activity and event identity

A finite hunter delivered a DHCP request at second 0, a retransmission timestamped 5 after another record had advanced the file clock to 8, and a response at 16. With a ten-second timeout the processor received a unique association and the original packet times. A late unmatched request cannot revive an expired exchange. [Hunter and mTLS processor test](../../internal/pkg/hunter/offline_events_integration_test.go) and [association tests](../../internal/pkg/dhcp/clock_domain_test.go).

The same timing pattern previously split a three-packet TCP connection into two summaries and lost the start of an HTTP request. Native file packets, capture envelopes and both prepared-file paths now produce the complete request and one connection summary. A sequenced TCP gap filled by a physically older packet can finish the message; its bytes retain their captured times. The tests also exercise fresh and replacement SYNs, equal timestamps, the exact idle deadline and bilateral UDP traffic. [File activity regressions](../../internal/pkg/eventanalysis/replay_flow_retention_test.go).

A reused DNS ID now remains ambiguous through its full replay window. Previously the same trace assigned a one-second RTT to a response with two possible requests. A separate unique request produced the seven-second interval between its physical query and response. [Replay DNS events](../../internal/pkg/eventanalysis/dns_live_clock_test.go).

All file hunter event profiles bind these semantics to a new producer fingerprint. A pending spool stays bound to its original producer and a drained spool can rotate. The live revision applies when inventory is enabled or the profile can emit DHCP or NTP observations. Dedicated live DNS and TLS profiles with inventory disabled retain their prior binding for this change. Sniff and local watch file event IDs incorporate the replay revision separately from a caller's profile text. [Spool migration](../../internal/pkg/hunter/event_policy_recovery_test.go), [durable receiver order](../../internal/pkg/hunter/offline_events_integration_test.go) and [offline event identity](../../internal/pkg/events/identity_test.go).

### SIP completion timers on native capture

After BYE or CANCEL, a timer wakeup now checks the owning source clock and the call generation before removing the call. A native tap child also checks grace expiry before allowing an endpoint lookup. Tests advance two child clocks independently and reuse the same Call-ID after retirement. [Hunter call tracker](../../internal/pkg/voip/calltracker_clock_test.go) and [tap child lookup](../../internal/pkg/voip/processor/observation_clock_test.go).

The central tap aggregator, call correlator and completion monitor now use the native source clock for its physical call namespace. A transported input repeating both the tap ID and Call-ID retains its own lifetime. The single-child and scoped native tap tests send terminal signaling through the parser with backward packet timestamps. Endpoint lookup observes expiry at equality before the central monitor runs. Delayed completion cannot close a new central writer generation or remove endpoints belonging to the next native call. [Tap and transported call tests](../../internal/pkg/processor/native_live_call_test.go), [source scope and cleanup](../../internal/pkg/processor/replay_call_analysis.go) and [call decision time](../../internal/pkg/voip/call_aggregator.go).

### Shared ESP context capacity

The existing 4,096-entry file ESP context limit now applies across the pass. It also bounds the live activation. Validated SPI and IPv6 fragment context draw from the same allowance across interfaces, admission domains and concurrent file cursors. Sweeping expired context and closing or resetting a cursor release its slots. An exhausted live owner reports the limit and retains existing valid context. A file reader returns an explicit capacity error before publishing the refused record. Tests exercise two live domains and simultaneous PCAP cursors. The affected event producers bind their new analysis policy before reopening a spool. [Capacity and reader tests](../../internal/pkg/capture/esp_context_budget_test.go) and [spool recovery](../../internal/pkg/hunter/event_policy_recovery_test.go).

### Selected packets refused at the finite shutdown boundary

A selected finite hunter packet that reaches its shutdown deadline before staging increments the shutdown discard field. Capture-queue retirement still counts inputs the hunter abandoned before selection. A separate staged product can subsequently retire at shutdown and increments the shutdown field once. The receiver test observes the values in processor heartbeats, status, topology and public JSON. Untyped refusals from custom forwarding callbacks remain outside those stage totals. [Processor-facing test](../../internal/pkg/hunter/finite_selected_shutdown_integration_test.go) and [staging and retry tests](../../internal/pkg/hunter/forwarding/finite_selected_refusal_test.go).

### Disk overflow applicability in the effective hunter report

The effective report and startup both reject legacy disk overflow for reliable packet mode and best-effort file replay. For those profiles a disabled overflow switch and its capacity are reported as inactive. Live best effort retains the configured capacity. Tests drive CLI, environment and selected YAML inputs through the report and use actual startup checks for live and file reliable configurations. [Effective configuration fixtures](../../cmd/show/config_test.go) and [reliable startup](../../internal/pkg/hunter/packet_destination_config_test.go).

### Checked hunter batch capacity and reconnect inputs

The hunter validates negative and overflowing batch capacity before creating a channel or starting workers. Cobra startup tests cover the CLI, canonical environment and selected YAML, including a valid higher-priority setting overriding a malformed lower-priority value. The checked Go constructor also rejects invalid capacity and timing. The configured queue remains owned by the forwarding manager when transport reconnects. Retry configuration governs attempt count and timing. [CLI resource tests](../../cmd/hunt/resource_config_test.go), [failover preflight](../../cmd/hunt/failover_config_test.go) and [forwarder constructor tests](../../internal/pkg/hunter/forwarding/resources_test.go).


### Capture clock verification across hunter and tap

Live capture uses the installed elapsed-time source for fragment and ESP context, SIP queue promotion, protocol classification and native parser state. A file pass advances from valid record timestamps, including records rejected by its capture filter. Active protocol state and connection reassembly expire against this progress, while event times, DNS RTT and packet timestamps keep their physical meaning. A new pass starts with fresh state. [Fragment clocks](#live-fragment-expiry-across-an-idle-sweep), [native hunter boundaries](#live-hunter-clocks-at-native-protocol-boundaries), [native tap boundaries](#live-native-protocol-clocks-on-tap), [file runtime ingress](#file-replay-activity-and-event-identity) and [pass progress across files](../../internal/pkg/capture/offline_fragment_pool_test.go).

Paused replay still loses expired authorization. Waiting for output capacity does not advance replay time, and cancellation interrupts replay pacing. Preselection SIP proof and retired-lifetime receipt guards have separate clocks. Capture progress does not control TLS verification, route retry delays or the configured shutdown deadline. [Paused authorization](../../internal/pkg/hunter/replay_authorization_expiry_test.go), [file pacing and backpressure](../../internal/pkg/capture/offline_pacing_test.go), [retired proof guard](../../internal/pkg/voip/admission/reliable_clock_test.go), [failover timing](../../internal/pkg/failover/cooldown_boundaries_test.go) and [shutdown ownership](../../internal/pkg/hunter/shutdown_test.go).


### Physical fragment groups in native tap PCAP output

A selected reassembled IPv4 or IPv6 datagram carries the original records admitted by the fragment owner. Unified, per-call and rotating PCAP writes use the physical group in input order. The analysis path keeps the decoded datagram. The command fixture exercises the SIP allow rule, an unmatched datagram, an exact duplicate fragment, reverse fragment offsets, a backward timestamp and captured lengths shorter than wire lengths. It compares each output frame byte for byte and confirms both the per-call-only and rotating-only configurations request retention. A PCAPNG fragment with no physical timestamp fails the classic PCAP write before any member of its group is written. [Command output regressions](../../cmd/tap/fragment_originals_test.go).

An inherited legacy grant or learned filter reference must cover every original fragment's capture time. The admission regression tests both interval endpoints, missing time and an unavailable time validator. An independent direct match can still write the physical group without the rejected inherited attribution. File replay refuses policy replacement while the pass is active. [Fragment selection](../../internal/pkg/processor/source/fragment_selection_test.go) and [file policy boundary](../../internal/pkg/processor/source/offline_owner_test.go).

Both IP families share a finite pass allowance for retaining physical fragments and their completion workspace. Completed groups use the same backing identity through capture admission and native forwarding queues. Cancellation, section changes, conflicts and expiry release pending owners. Output borrows that backing until the writer finishes. Fixtures verify expiry, overlap rejection, queue release, writer acknowledgement, error propagation, and preservation of outer fragments when the reconstructed datagram decodes to an inner VXLAN packet. [Capture and budget regressions](../../internal/pkg/capture/fragment_originals_test.go) and [writer regressions](../../internal/pkg/processor/pcap/fragment_originals_test.go).

Live `tap voip` uses the same physical output for reconstructed IPv4 and IPv6 datagrams. Each group belongs to one activated handle, physical scope and observed application/media policy generation. A publication crossed during a backend read cannot contribute to a group. A group's generation must still be current at capture dequeue and processor handoff. The native source counts the former as capture queue retirement and the latter as a queued boundary refusal. Removal and reinstallation of an identical learned rule cannot claim an older group. A new complete group under the new rule remains eligible. [Capture policy tests](../../internal/pkg/capture/live_fragment_originals_test.go) and [source policy tests](../../internal/pkg/processor/source/live_fragment_policy_test.go).

A single retention allowance covers pending groups and completion workspace across live handles and both IP families. Capture queue and collector budgets take ownership at handoff. A two-reader fixture exercises the aggregate limit while a completed group waits. The isolated virtual Ethernet command fixture verifies unified and per-call PCAP bytes, lengths, timestamps and order for selected IPv4 and IPv6 fragments, with duplicate and unmatched inputs. An injected write failure returns through processor startup and releases the accepted reservations. [Real tap command](../../cmd/tap/fragment_originals_linux_test.go) and [writer failure](../../internal/pkg/processor/live_fragment_output_linux_test.go).

Live forwarding and finite replay also support these groups through authenticated processor contracts. Proof through a TCP parser that combines packets into a new SIP result remains open. [Direct best-effort live forwarding](#physical-fragment-groups-in-direct-live-hunter-capture), [best-effort live relay](#physical-fragment-groups-through-best-effort-live-relays), [direct reliable live forwarding](#physical-fragment-groups-in-direct-reliable-live-capture), [reliable live relay](#physical-fragment-groups-through-central-reliable-live-relays), [direct best-effort replay](#physical-fragment-groups-in-finite-hunter-replay), [best-effort replay relay](#physical-fragment-groups-through-finite-best-effort-relays) and [direct reliable replay](#physical-fragment-groups-in-direct-reliable-replay).

### Cleared HTTP keylog settings in reliable hunter startup

An explicitly empty canonical keylog setting clears a lower-priority YAML path for both the file and pipe controls. Previously the reliable constructor re-read those settings and could reject the original path after command validation had accepted the clearing override. The command now passes its resolved decision to the constructor. An effective keylog request still fails before opening a reliable spool. Direct callers retain the independent shared HTTP checks. [Configured spool and preflight tests](../../cmd/hunt/http_reliable_config_test.go).

### Effective SIP retention limits

The effective configuration report now covers 68 settings. The SIP retention rows use the same typed resolver as capture startup and report separate payload and metadata byte limits shared across the producer’s SIP buffers. Tests verify both defaults, a selected YAML value, the environment override of a malformed lower-priority value, and preservation of the largest unsigned byte count in both capture modes. [Runtime resolver](../../internal/pkg/sipretentionconfig/config.go) and [command report](../../cmd/show/config_test.go).

### Effective buffered TCP SIP settings

`show config --effective --protocol voip` adds the buffered SIP connection cap and live reader idle timeout to the common report. Both use the hunter’s typed startup resolvers. The connection cap retains zero as unlimited, and the idle report keeps the zero request alongside the 120-second default in nanoseconds. File replay uses the connection cap and its own observation clock. Event forwarding marks both settings inactive. Real `all` and `cli` commands were exercised against a selected YAML file. [CLI diagnostics](../../cmd/show/config_test.go), [VoIP flags and environment](../../cmd/hunt/tcp_stream_config_test.go) and [shared resolvers](../../internal/pkg/hunterconfig/tcp_sip.go).

### Buffered TCP SIP settings on native tap

Native `tap voip` validates the connection cap and idle timeout before debug or capture startup and passes the selected values to its buffered SIP reader. CLI, documented environment and selected YAML use the same precedence and validation as hunter. Explicit zero leaves connections unlimited or selects the 120-second live idle default. A split SIP message expires at the configured live reader deadline, while a paused file replay retains and completes the same message at its recorded time. The race-tested regression exercises both factories together. [Command preflight and factory tests](../../cmd/tap/tcp_stream_limit_test.go) and [shared resolver](../../internal/pkg/hunterconfig/tcp_sip.go).

### Best-effort disk replay losses

When a best-effort disk reader permanently discards a record before RPC, it counts known packet products and unknown-cardinality records separately. Known products continue to contribute to the legacy batch drop total. The record counter has its own units. A source reports measured zero once its replay reader is available. Temporarily deferred reads leave both counts unchanged. Closing a route uses the existing retirement accounting. [Sender tests](../../internal/pkg/hunter/forwarding/disk_retirement_test.go) and [source counter tests](../../internal/pkg/hunter/stats/best_effort_handoff_test.go).

The processor keeps heartbeat and received batch reports separate, including their source counter epoch and saturation marker. Actual TLS and relay tests verify both counts through processor status and topology. CLI JSON and the remote Statistics and Nodes views preserve absent, zero and nonzero values without adding unknown record counts to packet totals. [Processor batch reports](../../internal/pkg/processor/packet_batch_reports_integration_test.go) and [JSON projection](../../internal/pkg/statusclient/stage_loss_telemetry_test.go).

### Forwarding payload capacity refusals

The source reports `forwarding_payload_refused_packet_products` when a selected envelope cannot fit the forwarding pool or cannot coexist with the finite pass’s required retained state. The capacity outcome belongs to the source counter epoch and is separate from route, disk reader, parser and authorization outcomes. A successful wait and a canceled wait leave the capacity count unchanged. Ordinary live staging preserves its existing packet-drop count. Finite capture still reports terminal production failure through its completion path. [Hunter forwarding tests](../../internal/pkg/hunter/forwarding/finite_raw_payload_test.go) and [native queue tests](../../internal/pkg/processor/source/forwarding_payload_test.go).

The processor projects the field to status, topology, received-batch reports and remote diagnostics. Old peers and unavailable sources omit it. Native tap reports it through local status with the same packet-product units. [Processor fixtures](../../internal/pkg/processor/packet_batch_reports_integration_test.go) and [native telemetry](../../internal/pkg/processor/local_queue_refusal_test.go).

### Forwarding metadata capacity refusals

`forwarding_metadata_refused_packet_products` counts observed packets abandoned when metadata preparation exhausts the forwarding byte allowance. Some native paths prepare metadata before their final selection, so this counter is independent of selected staging refusals. Invalid metadata, canceled waits and successful finite retries have separate outcomes. Existing producer paths retain their legacy accounting. The processor preserves the source epoch and measured zero through heartbeat status, topology and received-batch reports, including relay and reliable delivery. [Hunter preparation tests](../../internal/pkg/hunter/forwarding/finite_raw_payload_test.go), [tap preparation tests](../../internal/pkg/processor/source/metadata_budget_test.go) and [processor tests](../../internal/pkg/processor/packet_batch_reports_integration_test.go).

### Physical fragment groups in finite hunter replay

Finite best-effort `hunt voip` can request version 1 for physical fragments. The mutual-TLS peer must confirm it at registration and again at replay readiness, including after failover. Legacy traffic keeps its existing representations. The processor fences the version and authenticated leaf for the replay pass. Compatible physical records carry original bytes, lengths, exact timestamp availability and physical arrival order beside one logical datagram. Live capture has a separate profile. [Sender negotiation](../../internal/pkg/hunter/connection/best_effort_replay_test.go), [wire profile fences](../../internal/pkg/packetwire/offline_fragments_test.go) and [receiver tests](../../internal/pkg/processor/fragment_originals_replay_test.go).

Before receiving credit for a logical packet, the processor verifies that native reassembly of its contributors produces the claimed analysis bytes and capture facts. The verifier checks completion at the final contributor, rejects mixed or inconsistent groups, and checks a supplied SIP Call-ID against the reconstructed payload. Raw validation bounds record count before decoding. The sender accounts for retained fragment backing and checks the full message size before sending. Both address families pass real command replay across two passes, including backward timestamps, original length and capture length differences, duplicate fragments, and unmatched inputs. The central unified and per-call PCAP files retain both originals for each accepted datagram. A corrupted group earns zero receipts, and an incompatible monitor is refused while central output completes. [Native reconstruction](../../internal/pkg/capture/verify_fragment_originals_test.go), [wire validation](../../internal/pkg/signedwire/fragment_originals_test.go) and [command PCAP fixture](../../cmd/hunt/fragment_originals_integration_test.go).

Version 1 covers independently selected outer IP reconstruction ending in UDP or TCP. Compatible packet relays carry the same file profile to the terminal. Monitor transport, inherited-only selection and further transforms remain open. `show config --effective` reports the selected option and its source for file replay and live contexts. [File relay evidence](#physical-fragment-groups-through-finite-best-effort-relays) and [configuration test](../../cmd/show/config_test.go).

### Independent direct selection with inherited fragment attribution

At final sender handoff, the hunter rechecks the original direct alternatives of a group that also matches a call. A surviving alternative keeps every valid direct ID. The transport projection removes the inherited IDs and evidence and omits the RTP call association. A group with only inherited selection is refused at that product, so other accepted packets in its batch can reach the processor. The replay half-closes the active stream, waits for the processor to finish the accepted prefix and still reports incomplete delivery. The real command fixture verifies both outcomes with the same SIP negotiation and physical RTP fragments. [Final selection checks](../../internal/pkg/hunter/forwarding/finite_replay_queue_test.go), [live transport fixture](../../cmd/hunt/fragment_originals_integration_test.go) and [sender settlement](../../internal/pkg/hunter/forwarding/delivery.go).

### Verified VXLAN views in finite fragment replay

The base fragment capability and the optional reassembled-view recipe are negotiated independently. A finite pass keeps the selected versions across reconnect. A plain group remains compatible with a base-only processor. A batch needing the VXLAN recipe fails before transmission if the active stream lacks it. Ordinary streams, reliable paths and packet monitoring retain their existing representation limits. [Sender negotiation](../../internal/pkg/hunter/connection/best_effort_replay_test.go), [downgrade regression](../../internal/pkg/hunter/forwarding/finite_replay_queue_test.go) and [receiver fencing](../../internal/pkg/processor/fragment_originals_replay_test.go).

The processor independently reassembles the physical records and verifies one bounded VXLAN extraction to the claimed inner Ethernet packet. It derives the original IP family, VXLAN endpoints and VNI from those validated bytes and keeps the ordered encapsulation on the file observation. Tests cover VLANs, scope depth, truncated and altered data, and invalid or additional recipe steps. The command fixture sends IPv4/Ethernet and IPv6/raw VXLAN groups across two passes and verifies the original bytes, link type, lengths, timestamps and order in central unified and per-call PCAP files. [Capture verifier](../../internal/pkg/capture/verify_fragment_originals_test.go), [predecode bounds](../../internal/pkg/signedwire/fragment_originals_test.go) and [command fixtures](../../cmd/hunt/fragment_originals_integration_test.go).

### Reliable retention refuses unnegotiated fragment originals

Outside the explicit reliable fragment capture profile, origin storage checks every envelope for physical fragment originals before encoding the batch or allocating its durable sequence. It reports the unsupported representation as the source failure. The regression places a group after an ordinary exact file packet and verifies that the preceding durable batch keeps its digest, sequence, and storage profile in both legacy and prepared file-provenance stores. [Storage boundary](../../internal/pkg/hunter/reliable_packets.go) and [race-tested regression](../../internal/pkg/hunter/offline_retention_test.go).

### Physical fragment groups in direct reliable replay

`hunt voip --preserve-fragment-originals` can use a directly connected, mutually authenticated processor for reliable custody. The sender requires group and VXLAN recipe support at registration and at signed stream readiness with exact file provenance and session retirement. A prepared origin retains that requirement even when restarting without the capture option. A missing capability leaves pending custody in place. LI handover remains outside this profile. [Startup and readiness](../../internal/pkg/hunter/packetforwarding/offline_provenance_test.go).

The processor verifies native reconstruction and the optional VXLAN view before issuing a receipt for the logical product. The sender and receiver persist the group in checkpoint formats 5 and 4, respectively. Their bounds checks run before decoding the stored sidecars. Pending records keep digests and receipts across private and encrypted restart, including older derived records alongside a verified group. A changed physical record earns no custody. Central processing writes the original contributors and an incompatible monitoring subscriber receives an explicit refusal. [Sender store](../../internal/pkg/packetspool/fragment_originals_test.go), [custody store](../../internal/pkg/packetreceipt/fragment_custody_test.go), [mutual TLS and recovery](../../internal/pkg/processor/reliable_fragment_custody_test.go) and [predecode tests](../../internal/pkg/packetwire/offline_fragments_test.go).

The command tests verify plain IPv4 and IPv6 and both VXLAN outer address families over two reliable passes. Unified and per-call files preserve original bytes, captured and wire lengths, timestamps and order. The sender retires each pass after the receiver accounts for one logical product. The RTP fixture preserves independently selected groups and completes the accepted prefix when inheritance alone cannot be represented. An older processor's registration leaves a previously assigned group and its digest intact without opening a packet stream. [Command replay](../../cmd/hunt/fragment_originals_integration_test.go) and [incompatible-peer fixture](../../cmd/hunt/reliable_fragment_readiness_test.go).

### Physical fragment groups through central reliable relays

With central custody, each relay presents its own verified TLS identity and current packet registration. The upstream processor checks its configured delegation for the original hunter. Each hop pins both fragment versions to that registration and confirms the same pair on the payload-free reliable stream. The terminal processor prepares storage and signs readiness for the original sender. A route that cannot carry the exact profile fails before the hunter opens capture or sends pending payload. The hunter identifies reliable offers during registration. Best-effort fragment offers to a packet relay fail at registration. [Registration and replacement](../../internal/pkg/processor/downstream/packet_stream_registration_test.go), [upstream selection](../../internal/pkg/processor/upstream/reliable_fragments_test.go), [readiness downgrade tests](../../internal/pkg/processor/reliable_fragment_relay_test.go) and [best-effort registration](../../internal/pkg/processor/fragment_originals_replay_test.go).

Each relay verifies reconstruction and forwards the original batch under its immediate hop identity. The batch digest and central receipt stay bound to the hunter, producer session, capture epoch and destination. Command tests run two passes through one and two relays with plain IPv4, IPv6 and IPv6 VXLAN. The terminal processor writes the original contributors to unified and per-call PCAP files and records one logical custody product per datagram. A denied delegation leaves the assigned group and its digest in the sender spool. A changed contributor is refused at the relay before it reaches central custody. [Command replay and retained denial](../../cmd/hunt/reliable_fragment_relay_test.go) and [relay payload validation](../../internal/pkg/processor/reliable_fragment_relay_test.go).

### Physical fragment groups in direct live hunter capture

`hunt voip --preserve-fragment-originals` supports direct live best-effort packet forwarding with verified mutual TLS and memory-only queues. A live capability bound to the current registered certificate must be selected before the hunter opens capture. The physical group keeps the native capture epoch, handle slot and selection publication separate from its delivery identity. The sender checks that publication at capture, callback, batch seal and final handoff. [Source generation and readiness](../../internal/pkg/hunter/capture/fragment_policy_test.go), [callback and startup](../../internal/pkg/hunter/live_fragment_capture_test.go) and [client registration](../../internal/pkg/hunter/connection/live_fragment_stream_test.go).

The processor independently checks outer reassembly and optional VXLAN extraction. The verified native scope keeps detector and event identities separate across overlapping handles. Physical frame data, lengths, ordered contributors and timestamp availability feed the central PCAP writers. The processor counts one logical product per group. An incompatible monitor receives an explicit refusal. Legacy transports and unprepared stores reject the live sidecar. [Live codec](../../internal/pkg/pipeline/grpcadapter/live_fragments_test.go), [predecode tests](../../internal/pkg/packetwire/live_fragments_test.go) and [receiver receipt, PCAP and scope](../../internal/pkg/processor/live_fragment_ingress_test.go).

The isolated virtual Ethernet test runs the real command and processor with kernel filtering and mutual TLS. Plain IPv4, plain IPv6 and IPv6 VXLAN produce six exact physical frames in unified and per-call PCAPs. An unmatched datagram and duplicate contributor produce no extra logical products. [Live kernel command](../../cmd/hunt/live_fragment_originals_linux_test.go).

### Physical fragment groups in direct reliable live capture

`hunt voip --preserve-fragment-originals --packet-delivery-profile reliable` confirms the live profile on the current mutually authenticated registration and requires a signed readiness receipt before opening capture. The sender checks each group's current native selection publication before assigning durable identity. A prepared spool requires the same profile when reopened without the flag. Existing file and live profiles can coexist in the same store as separate batches. [Sender admission](../../internal/pkg/hunter/forwarding/live_fragment_custody_test.go), [registration](../../internal/pkg/hunter/connection/live_fragment_stream_test.go) and [readiness](../../internal/pkg/hunter/packetforwarding/live_fragments_test.go).

The terminal processor verifies the original records and reconstructs the logical datagram before signing custody. Retained live groups use historical observation time and keep their original capture scope. Recovery preserves stored bytes, digests and receipts, and repeat delivery does not create another custody product. Origin format 6 and terminal format 5 retain older ordinary and file records alongside the new live records. Predecode checks bound the physical records and refuse batches that combine live and exact file sidecars. [Wire fixtures](../../internal/pkg/packetwire/durable_profile_test.go), [origin recovery](../../internal/pkg/packetspool/live_fragment_originals_test.go), [terminal recovery](../../internal/pkg/packetreceipt/live_fragment_custody_test.go) and [mutual TLS receiver](../../internal/pkg/processor/reliable_live_fragment_test.go).

The live command test sends IPv4, IPv6 and IPv6 VXLAN groups across an isolated virtual Ethernet pair. Unified and per-call PCAPs preserve the original bytes, lengths, times and member order. The terminal store accounts for three logical products, and the sender releases them after the verified receipts. [Live kernel command](../../cmd/hunt/live_fragment_originals_linux_test.go).

### Physical fragment groups through central reliable live relays

Central reliable custody selects the live fragment profile independently of the file profiles at each mutually authenticated packet registration. Every hop checks its registered version at the payload-free open and confirms the same version from the terminal response. The terminal signs readiness for the original sender. Each relay verifies native reconstruction and any VXLAN extraction before forwarding the immutable batch. A live group keeps historical observation authority at every hop. [Registration and replacement](../../internal/pkg/processor/downstream/packet_stream_registration_test.go), [outbound confirmation](../../internal/pkg/processor/upstream/reliable_live_fragments_test.go) and [relay refusal fixtures](../../internal/pkg/processor/reliable_fragment_relay_test.go).

The command tests exercise one and two relays, a retained prior group, and new IPv4, IPv6 and IPv6 VXLAN capture. They verify the original records in unified and per-call PCAP, a single logical custody product per group at the terminal, and the sender's release after the signed receipts. A denied origin delegation leaves the previous group's bytes and digest in the sender spool and prevents live capture activation, including when the capture flag is omitted. A missing profile, altered contributor or attempt to claim current authority is rejected before payload reaches the terminal. [Native capture and denial](../../cmd/hunt/live_fragment_originals_linux_test.go) and [authenticated relay tests](../../internal/pkg/processor/reliable_fragment_relay_test.go).

### Physical fragment groups through best-effort live relays

Versioned processor registration selects the best-effort live fragment profile independently of reliable and file forwarding. The payload-free relay open binds one original hunter and checks that hunter's delegation at each receiving processor before returning readiness. The origin stream is bounded by the processor's capture limit and retires when its incoming registration or upstream stream is retired. The ordinary multiplexed packet stream keeps its existing capability and learned-evidence negotiation. [Registration and replacement](../../internal/pkg/processor/downstream/packet_stream_registration_test.go), [origin binding](../../internal/pkg/processor/live_fragment_relay_test.go), [bounded admission](../../internal/pkg/processor/live_fragment_relay_admission_test.go) and [route lifecycle](../../internal/pkg/processor/upstream/live_fragment_relay_test.go).

Each hop verifies the complete physical group and any negotiated VXLAN reconstruction, then hands off the original batch under its own authenticated relay identity. The terminal checks the group again before analysis and PCAP output. The command fixtures exercise IPv4, IPv6 and IPv6 VXLAN across one and two relays, compare the original frame bytes and capture facts in unified and per-call output, and count one product per datagram at the terminal. A denied origin keeps capture closed and produces no packet report at either processor. A malformed contributor or changed origin is refused before processing. [Native command tests](../../cmd/hunt/live_fragment_originals_linux_test.go) and [authenticated refusal tests](../../internal/pkg/processor/live_fragment_relay_test.go).

### Physical fragment groups through finite best-effort relays

The finite relay confirms the origin's delegation and independently negotiates original packet views, exact file provenance, physical fragment originals and the optional VXLAN recipe. A payload-free open pins the original hunter, producer session and capture epoch. Each hop verifies reconstruction before forwarding the unchanged batch. The terminal uses the same prepared output owner as direct replay and preserves historical packet provenance. [Wire profile](../../internal/pkg/packetwire/best_effort_offline.go), [relay transport](../../internal/pkg/processor/upstream/best_effort_replay_relay_test.go) and [terminal ownership](../../internal/pkg/processor/best_effort_replay_registration_test.go).

The relay carries flow-only controls while input is paused, then forwards the hunter's deliberate half-close and waits for the terminal to join its accepted output before reporting EOF. Each relay keeps its upstream registration for the lifetime of the pass, including payload reconnect on the same incoming registration. A replacement route cannot acknowledge a suffix after losing the previous route's accepted prefix. Regression tests exercise an idle resume, a blocked terminal close, route replacement after acknowledgement, and bounded admission. [Relay barriers and route continuity](../../internal/pkg/processor/best_effort_replay_relay_test.go).

The real hunter replays two passes through one and two mutual-TLS relays and checks the exact IPv4, IPv6 and VXLAN originals in terminal unified and per-call PCAP files immediately on command return. A denied origin cannot start replay. The RTP fixture verifies successful independent selection and the accepted signaling prefix when an inherited-only group is refused. [Command replay and denial](../../cmd/hunt/reliable_fragment_relay_test.go) and [accepted prefix regression](../../cmd/hunt/fragment_originals_integration_test.go).

### Original TCP SIP segments in finite tap PCAP

Native finite VoIP tap can retain each full physical TCP record for an independently selected SIP message. This covers eligible Ethernet records and raw IP from one classic PCAP input. The collector checks that the contributors share a physical observation scope, encapsulation, and selection publication and that each segment's entire TCP payload belongs to the message. Native assembler pages, parser ranges, and the admitted result share the existing SIP retention budget. Both PCAP writers consume the borrowed records before releasing the result. Call analysis and selection use one reconstructed SIP message. [Native parser and ownership regression](../../internal/pkg/voip/tcp_originals_test.go), [acknowledged writer](../../internal/pkg/processor/pcap/fragment_originals_test.go).

Command fixtures check original bytes, lengths, link type, and nanosecond timestamps in unified and per-call PCAPs, including timestamps that move backward in capture order. Coalesced neighbors, truncated records, and messages admitted only through a prior local match use the synthesized SIP packet, which contains only the selected message. An output file can contain both representations with the same link type. [VoIP tap command coverage](../../cmd/tap/voip_local_selection_test.go).

### Original TCP SIP segments in live tap PCAP

Native live VoIP tap can preserve whole Ethernet TCP contributors in unified and per-call PCAP when all prepared sources supply compatible Ethernet framing. Capture samples the physical policy around each read and binds eligible records to the activation, handle and physical ordinal. The group must share one handle, observation scope and publication. Assembler and output ownership use the same SIP payload and metadata limits as finite replay. [Capture admission and blocked-read checks](../../internal/pkg/capture/live_tcp_originals_test.go) and [assembler group checks](../../internal/pkg/voip/tcp_originals_test.go).

The source checks the physical publication at injection, batch seal and processor dequeue. An independently admitted reconstructed SIP packet may still reach the writer after its physical group becomes ineligible. Inherited-only admission uses the reconstructed packet. If an acknowledged original-record write fails, tap returns the write error and joins the source. [Selection and publication regressions](../../internal/pkg/processor/source/tcp_injection_selection_test.go) and [original-output failure regression](../../internal/pkg/processor/live_fragment_output_linux_test.go).

The live command test sends a directly selected split INVITE over a private Ethernet pair. Unified and per-call PCAP preserve both original records in capture order and agree on their bytes, lengths, link type and capture timestamps. An inherited UPDATE and a selected UPDATE sharing a segment with an excluded INVITE write one synthesized packet each. The private network test also runs the IPv4 and IPv6 original-fragment cases. [Live tap command regressions](../../cmd/tap/fragment_originals_linux_test.go).

### Original TCP SIP segments in direct finite hunter replay

`hunt voip --preserve-tcp-originals` offers a separate version at authenticated direct best-effort registration. Every finite stream confirms the exact version before replay starts and pins it on reconnect. The hunter confirms the original direct proof before attaching the physical records and again at the send boundary. The existing SIP budget owns the original data and ordinals through forwarding, including queue cancellation. [CLI and transport checks](../../cmd/hunt/offline_config_test.go), [readiness and downgrade tests](../../internal/pkg/hunter/connection/best_effort_replay_test.go), [direct proof and queue ownership](../../internal/pkg/hunter/forwarding/finite_replay_queue_test.go) and [native assembler retention](../../internal/pkg/voip/finite_sip_publication_hunter_test.go).

The processor bounds the wire group before decoding. It checks full Ethernet framing, one directional TCP flow and encapsulation, contiguous coverage, file provenance, the final-byte record and SIP attribution before accepting the packet. One logical SIP message drives analysis. Checked original records reach the PCAP writers in physical order. The receiver refuses malformed groups before recording receipt, and an incompatible stream cannot borrow a pass with a different version. The authenticated hunter owns selection, while the processor verifies reconstruction and capture facts. [Predecode checks](../../internal/pkg/signedwire/tcp_originals_test.go), [exact reconstruction tests](../../internal/pkg/pipeline/grpcadapter/offline_tcp_originals_test.go) and [terminal receipt boundary](../../internal/pkg/processor/offline_tcp_originals_test.go).

The real hunter replays two IPv4 and two IPv6 Ethernet passes over mutual TLS. Unified and per-call PCAP contain exact original bytes, lengths and timestamps for the complete selected segments and only the selected logical SIP bytes for the inherited or coalesced cases. The tests read the PCAP files after hunter EOF while the processor is still running. [Native command tests](../../cmd/hunt/offline_tcp_originals_integration_test.go).

### Original TCP SIP segments through finite best-effort relays

The same hunter option can replay through mutually authenticated packet relays. Each processor pins support to the negotiated packet registration and confirms the TCP version before the hunter reads the file. The receiver at each hop checks that the immediate relay is delegated the original hunter identity. Each intermediate processor verifies exact TCP coverage and SIP attribution before recording receipt and forwarding the original wire batch. The terminal processor runs the same verification and writes the original records to unified and per-call PCAP. An accepted replay pass keeps its route and representation across a payload reconnect. [Downstream registration](../../internal/pkg/processor/downstream/packet_stream_registration_test.go), [relay readiness](../../internal/pkg/processor/upstream/offline_tcp_originals_relay_test.go) and [terminal admission](../../internal/pkg/processor/best_effort_replay_registration_test.go).

The IPv4 and IPv6 command tests replay twice through one and two processor relays. After hunter EOF, the running terminal has already written the exact original bytes, lengths and nanosecond timestamps in capture order. It also writes one selected logical SIP packet for inherited or coalesced messages. The intermediate processors forward the batches without processing a second logical copy. The refusal cases cover missing origin delegation and a peer that supports ordinary finite replay but omits the TCP originals profile. [Command replay and refusal tests](../../cmd/hunt/offline_tcp_originals_integration_test.go) and [relay validation before receipt](../../internal/pkg/processor/best_effort_replay_relay_test.go).

### Original TCP SIP segments in direct live hunter capture

`hunt voip --preserve-tcp-originals` enables a live profile for memory-only best-effort packet forwarding to a directly connected processor. The hunter confirms the exact profile during mutual-TLS registration and payload-free readiness. It checks all capture providers before activation. Each eligible Ethernet TCP group holds its physical records under the existing SIP retention budget through asynchronous analysis and forwarding. If the physical publication expires while the logical selection remains valid, the hunter sends the synthesized SIP packet. [Negotiation](../../internal/pkg/hunter/connection/live_fragment_stream_test.go), [capture startup](../../internal/pkg/capture/live_tcp_originals_test.go), [ownership](../../internal/pkg/voip/live_tcp_originals_hunter_test.go) and [send boundary](../../internal/pkg/hunter/forwarding/finite_replay_queue_test.go).

The terminal checks origin registration, bounds, ordered record identity, the completing TCP byte, and exact SIP bytes and attribution before accepting the group. The monitor receives one logical SIP observation. Unified and per-call PCAP retain the exact bytes, lengths, link type and capture time of each contributor. The isolated Ethernet tests exercise IPv4 and IPv6 and verify that inherited and coalesced messages still use the synthesized view. [Wire verification](../../internal/pkg/pipeline/grpcadapter/live_tcp_originals_test.go), [processor admission and monitoring](../../internal/pkg/processor/live_tcp_originals_test.go) and [live hunter command tests](../../cmd/hunt/live_tcp_originals_linux_test.go).

### Original TCP SIP segments in direct reliable hunter replay

`hunt voip --preserve-tcp-originals` supports reliable file replay to a directly connected processor over verified mutual TLS. The origin spool and receiver store prepare the TCP profile together with exact file provenance. The negotiated registration and signed readiness include the profile before replay. A reopened spool continues to require the stored capability when the capture flag is omitted. Earlier batches and receipt digests survive the store format upgrade. [Sender readiness](../../internal/pkg/hunter/packetforwarding/offline_provenance_test.go), [spool recovery](../../internal/pkg/packetspool/offline_tcp_originals_test.go) and [receiver recovery](../../internal/pkg/packetreceipt/offline_tcp_custody_test.go).

The spool verifies physical TCP coverage and SIP attribution before assigning a sequence, including the path that records a loss for a valid oversized batch. The processor verifies the same facts before granting custody, then reads the preserved records after restart and joins output before signing session retirement. Its logical analysis view includes the verified TCP endpoints while custody keeps the original wire bytes. The IPv4 and IPv6 command tests replay twice and verify exact bytes, lengths and timestamps in unified and per-call PCAP while the processor is still running. Inherited and coalesced messages retain the synthesized view. The tests also verify distinct retired sessions and logical receipt counts after reopening both stores. [Processor custody and retirement](../../internal/pkg/processor/reliable_offline_tcp_originals_test.go), [analysis projection](../../internal/pkg/pipeline/grpcadapter/offline_tcp_originals_test.go) and [command replay](../../cmd/hunt/offline_tcp_originals_integration_test.go).

### Original TCP SIP segments through central reliable relays

Central reliable replay pins the TCP version to each mutually authenticated packet registration and confirms it at the payload-free reliable stream open. The receiving processor checks the immediate relay’s delegation for the original hunter. Each intermediate process revalidates the original group before forwarding the unchanged batch. The terminal processor owns custody and signs the readiness, batch and joined retirement receipts that the hunter verifies. A relay forwards the signed receipt bytes unchanged. The reliable capability is negotiated independently of best-effort replay. [Registration rotation](../../internal/pkg/processor/downstream/packet_stream_registration_test.go), [upstream binding](../../internal/pkg/processor/upstream/reliable_offline_tcp_originals_test.go) and [relay admission and receipts](../../internal/pkg/processor/reliable_offline_tcp_relay_test.go).

The command tests replay IPv4 and IPv6 files twice through one and two relays and check exact bytes, lengths and timestamps in terminal unified and per-call PCAP before processor shutdown. The origin records signed retirement for both passes and the relays report zero processed packet products. A peer that omits the reliable TCP capability and a terminal that denies the origin each prevent replay. The origin spool retains the assigned records and their exact digest after either refusal, including when the capture flag is omitted. [Command replay and spool recovery](../../cmd/hunt/offline_tcp_originals_integration_test.go).

### Original TCP SIP segments through best-effort live relays

Each processor pins an independent live TCP version to the mutually authenticated packet registration. The payload-free open checks the immediate relay’s delegation for the original hunter and confirms the version and link width along the route. The hunter waits for this confirmation before opening capture. Each intermediate processor verifies the original records and SIP attribution before accounting for the batch or forwarding it unchanged. The terminal processor accounts for and analyzes the logical observation once and writes the physical records. [Upstream profile and generation](../../internal/pkg/processor/upstream/live_tcp_relay_test.go) and [processor ingress and rejection](../../internal/pkg/processor/live_tcp_relay_test.go).

The native Ethernet command tests exercise direct capture and one and two relays over IPv4 and IPv6. Terminal unified and per-call PCAP agree on the original bytes, lengths and timestamps, including synthesized output for coalesced and inherited SIP messages. The relays report zero locally processed packet products and hold no packet custody. When the terminal denies delegation for the originating hunter, the hunter leaves its interface closed. [Native capture and refusal](../../cmd/hunt/live_tcp_originals_linux_test.go).

### Original TCP SIP segments in reliable live capture

The live TCP profile uses the durable origin spool and terminal custody store with independent authenticated registration. The hunter confirms the route and verifies the terminal’s signed readiness before it opens any capture interface. A reopened spool offers the stored live profile even when the preserve flag is omitted. Before accepting a physical group, the origin checks its current publication and independent SIP selection. Each intermediate processor verifies the group before forwarding the unchanged batch. The terminal checks the group before granting custody, and the hunter verifies the terminal’s receipt before releasing the stored batch. [Sender readiness](../../internal/pkg/hunter/packetforwarding/live_tcp_originals_test.go), [wire bounds](../../internal/pkg/packetwire/durable_profile_test.go) and [central relay](../../internal/pkg/processor/upstream/reliable_live_tcp_originals_test.go).

The stores preserve existing digests and can hold separate legacy, file and live batches. Recovery keeps the physical activation scope separate from the durable delivery session. Processor detection state stays isolated by native activation and capture handle. A stored physical group uses the exact timestamp of its completing record and cannot claim current-capture authority. The native IPv4 and IPv6 command tests recover a retained physical group before sending new contributors through direct, one-relay and two-relay routes. They verify the terminal’s unified and per-call PCAP records, synthesized fallback and custody counts after reopening both stores. Missing capability and denied origin delegation keep the capture interface closed and leave the assigned batch and digest intact. [Origin store](../../internal/pkg/packetspool/live_tcp_originals_test.go), [terminal store](../../internal/pkg/packetreceipt/live_tcp_custody_test.go), [observation time](../../internal/pkg/processor/custody_observation_test.go) and [command recovery and refusal](../../cmd/hunt/reliable_live_tcp_originals_linux_test.go).

### Effective hunter reassembly budget

The hunter retains the selected `events.reassembly.max_retained_bytes` in its owned analysis policy. The canonical `LIPPYCAT_EVENTS_REASSEMBLY_MAX_RETAINED_BYTES` value takes precedence over YAML. An omitted setting selects the existing 64 MiB limit. Zero, malformed values and overflow fail before debug, capture or store setup. The TLS packet path validates its existing workspace minimum and passes the same checked policy to the native processor. `show config --effective` reports the configured byte value and its source. [Hunter startup checks](../../cmd/hunt/event_policy_test.go), [native TLS handoff checks](../../cmd/hunt/tls_config_test.go) and [diagnostic checks](../../cmd/show/config_test.go).

### Effective hunter pattern settings

Startup and `show config --effective` use the same typed pattern algorithm resolver. It preserves explicit flag, environment and selected configuration precedence. The diagnostic reports the existing pattern-memory request as unsupported with a null effective value. Omission shows the existing 64 MiB placeholder. Explicit malformed values show their source while suppressing the input. Hunter startup still refuses explicit memory requests before capture. [Shared resolver](../../internal/pkg/hunterconfig/pattern.go), [startup checks](../../cmd/hunt/pattern_config_test.go) and [CLI diagnostics](../../cmd/show/config_test.go).

### Hunter prequeue forwarding refusals

`prequeue_boundary_refused_packet_products` counts concrete envelopes refused by initial generation, authority, association, selection or evidence validation. The source collector advances the new count and its legacy dropped aggregate within one snapshot boundary. An active packet producer can report a measured zero. Event-only owners, older peers and native tap can omit the stage. Pre-callback probes, canceled work, queued refusals and queue capacity retain their existing counters. [Producer checks](../../internal/pkg/hunter/forwarding/prequeue_boundary_refusals_test.go) and [source lifetime](../../internal/pkg/hunter/stats/prequeue_boundary_test.go).

The processor preserves optional heartbeat measurements and immutable sender snapshots in received-batch reports. CLI and remote views show each observation under its own source epoch. A reader with the older batch schema can preserve the new field and verify the original signed receipt. [Heartbeat and topology](../../internal/pkg/processor/queued_boundary_telemetry_test.go), [remote views](../../internal/pkg/tui/queued_boundary_refusals_test.go) and [retained wire compatibility](../../internal/pkg/packetreceipt/queued_boundary_compatibility_test.go).

### Remote terminal receiver custody

Processor status and topology carry the terminal receiver's own epoch, distinct from sender spools and receipt progress. The topology node retains the terminal counters, and remote status refreshes update the matching processor. Nodes and Statistics show commits, processing checkpoints, duplicates and late observations per reported processor. Older peers can report the earlier counters with the committed count unavailable. The CLI topology projection retains measured zeros and omits unavailable fields. [Processor status and topology](../../internal/pkg/processor/raw_receiver_status_integration_test.go), [remote refresh](../../internal/pkg/remotecapture/processor_counters_test.go), [remote views](../../internal/pkg/tui/components/processor_counters_test.go) and [CLI projection](../../internal/pkg/statusclient/raw_packet_receiver_test.go).

### Fragmented TCP SIP in finite native tap

Single-file Ethernet `tap voip` replay verifies the physical IPv4 or IPv6 group behind a reconstructed TCP segment before retaining its records against the SIP payload and metadata limits. Exact message coverage requires every contributing segment in its entirety, with matching observation scope and distinct physical ordinals. Unified and per-call PCAP write the original fragmented and unfragmented records together in capture order. Selection and analysis use the reconstructed SIP message. [Retention and ordering](../../internal/pkg/voip/tcp_originals.go) and [proof and capacity tests](../../internal/pkg/voip/tcp_fragment_originals_test.go).

The command regression interleaves fragments from two TCP segments with an unfragmented segment and checks the physical bytes, Ethernet link type, nanosecond timestamps and lengths in both output files. A second case for each IP version coalesces an unselected message with the last segment and verifies synthesized output containing only the selected message. [Command replay test](../../cmd/tap/fragmented_tcp_originals_test.go).

### Fragmented TCP SIP in live native tap

An eligible native Ethernet reader assigns physical fragment and unfragmented records from the same handle ordinal sequence. A private stamp binds the completing fragment to the exact group, activation epoch and capture policy generation. Tap verifies the group before retaining it. Its existing processor injection checks require the physical publication at handoff, sealing and dequeue. If the publication retires while the selected SIP message is queued, output falls back to the synthesized message when its selection remains active. [Native reader and policy tests](../../internal/pkg/capture/live_tcp_originals_test.go), [VoIP retention tests](../../internal/pkg/voip/tcp_fragment_originals_test.go) and [queued handoff tests](../../internal/pkg/processor/source/tcp_injection_selection_test.go).

The isolated Ethernet command tests exercise interleaved IPv4 and IPv6 records and coalesced-message fallback. Unified and per-call output preserve the original bytes, capture order, times and lengths. The hunter v1 wire profile continues to require one complete TCP segment in each contributing frame. [Live command tests](../../cmd/tap/fragment_originals_linux_test.go).

### Canonical hunter string and list environment

Common hunter and shared forwarding settings now resolve explicit flags, documented `LIPPYCAT_` variables, selected YAML, and fallback values through the same typed resolvers. The scoped environment lookup prevents unprefixed dotted aliases from selecting a value through Viper `AutomaticEnv`. It retains access to the selected configuration owner for native types and explicit null checks. Hunter startup and the relevant effective diagnostic rows use the shared settings. The existing `PCAP_TIMEOUT_MS` alias is resolved separately. [Typed resolver tests](../../internal/pkg/cmdutil/string_setting_test.go), [hunter startup tests](../../cmd/hunt/common_config_test.go), [offline source tests](../../cmd/hunt/offline_config_test.go) and [effective configuration tests](../../cmd/show/config_test.go).

### Best-effort disk retirement record counts

The source collector counts unknown-cardinality overflow records settled at disk close by the latched route retirement or shutdown cause. It publishes these record counts in its existing source epoch beside the corresponding known packet-product settlement. Sources with disk overflow report measured zero, while sources without it omit the counts. Reader settlement, known product totals and shared memory queue ownership retain their existing accounting. The local close log includes the cause so final shutdown remains observable after the network closes. [Manager settlement tests](../../internal/pkg/hunter/forwarding/disk_retirement_test.go) and [source collector tests](../../internal/pkg/hunter/stats/retirement_test.go).

Heartbeat and sealed batch observations remain distinct in processor status, topology, CLI JSON and the remote views. The counters use additive optional fields. A reader with the prior descriptor can round-trip new batch statistics and preserve the original signed receipt. [Processor integration](../../internal/pkg/processor/packet_batch_reports_integration_test.go), [remote presentation](../../internal/pkg/tui/components/statistics_losses_test.go) and [signed batch compatibility](../../internal/pkg/packetreceipt/send_error_compatibility_test.go).

### Effective packet acknowledgment scope

Hunter startup and `show config --effective` resolve `hunter.packets.ack_scope` through the same flag, environment and selected YAML setting. A reliable delivery request that omits the scope or explicitly supplies an empty value uses `receiver`. The diagnostic preserves the requested value and source, and reports a null effective value when receipt custody is inapplicable. Nonempty best-effort requests fail before debug, capture or store setup. [Startup checks](../../cmd/hunt/common_config_test.go), [CLI preflight regression](../../cmd/hunt/common_config_integration_test.go) and [diagnostic checks](../../cmd/show/config_test.go).

### Fragmented TCP SIP in direct best-effort hunter replay

`--preserve-fragmented-tcp-originals` selects the exact direct finite TCP profile before input begins. The hunter retains verified physical fragments for the TCP assembler and records a completing ordinal for each member of a fragmented segment. The ordinary SIP retention owner covers the membership directory and physical records. Sender and receiver validate complete independent selection. The processor reconstructs each claimed segment before checking TCP sequence coverage and the logical SIP result. It binds the completion timestamp to the fragment that supplied the final segment in sequence order and writes the physical records in file order. [Sender retention](../../internal/pkg/voip/tcp_originals.go) and [processor verification](../../internal/pkg/capture/verify_fragmented_tcp_originals.go).

Real command tests exercise repeated IPv4 and IPv6 replay with interleaved fragments, a late TCP gap, exact unified and per-call output, and synthesized fallback for coalesced messages with unselected neighbors. The same profile carries an ordinarily selected reassembled UDP datagram as one logical packet. Separate tests verify exact readiness, malformed membership and durable v1 compatibility. Finite best-effort readiness binds file provenance independently of the direct live profile and reliable custody. [Command integration](../../cmd/hunt/offline_fragmented_tcp_integration_test.go), [registration boundary](../../internal/pkg/processor/offline_tcp_originals_test.go) and [wire verification](../../internal/pkg/pipeline/grpcadapter/offline_fragmented_tcp_originals_test.go).

### Capture and delivery counter boundaries

| Observation | Counted unit and boundary | Owner and lifetime |
| --- | --- | --- |
| Original capture | One successfully read backend record before admission, reconstruction or selection. | The hunter or tap source run. Route and buffer replacement preserve its epoch. [Capture totals](../manual/src/part4-administration/operations.md#capture-totals) |
| Selected product | One packet-product envelope that survives selection when the source seals a batch, before queue or custody admission. | The packet source collector. A later send or replay leaves the source count unchanged. [Selected products and destination policy](../manual/src/part3-distributed/hunt.md#raw-packet-destination-access) |
| Intentional rejection | The attempted callback or concrete product refused by the reported stage. Pre-callback probes count attempts. Initial or queued forwarding refusal and the raw destination gate count concrete products at their respective boundaries. | The reporting source collector. A refusal count can be a subset of a legacy aggregate. [Wire definitions](../../api/proto/management.proto) |
| Best-effort handoff | Each product in a successful whole-message `Send`. A send error records an attempted delivery with uncertain remote outcome. | The source collector across connection replacements. Processor receipt has a separate owner. [Forwarding outcomes](../../internal/pkg/hunter/forwarding/manager.go) |
| Unique custody commit | Each product in a batch newly committed by the terminal reliable receiver. Processing checkpoints and duplicate receipts are separate observations. | The terminal receiver epoch, with independently recovered durable custody. [Receiver counters](#terminal-reliable-packet-receiver-counters) |
| Event loss | A refused or lost event at its owning stage. Before identity assignment, the count is unsequenced. After assignment, exact coverage identifies the affected event sequence ranges. | Capture and analysis, dispatcher, durable event session and receiver retain their separate scopes. [Event loss contracts](../../api/proto/management.proto) |
| Final local packet loss | A concrete product abandoned at its terminal local stage. Successful SIP demotion, ordinary nonmatches, transferred or retained products and uncertain RPC outcomes fall outside this observation. Overflow records with unknown cardinality retain record units. | The owner that settles the discard. Source and durable counters retain their own lifetimes and can overlap legacy drop observations. [Capture and forwarding discards](../manual/src/part4-administration/operations.md#capture-totals) and [disk close](#best-effort-disk-retirement-record-counts) |

Cumulative source and receiver values support comparisons within the corresponding reported epoch. A missing measurement is unavailable. A saturated count is a lower bound. Combining stages or successive snapshots cannot recover a unique count of lost original records.

### Fragmented TCP SIP in direct live best-effort hunter capture

The named native Ethernet sources share the existing physical capture sequence for unfragmented TCP and the IPv4 or IPv6 fragments behind a complete segment. The hunter confirms exact mutual-TLS profile readiness before capture. The retained group carries the activation, handle and selection publication into forwarding. If the physical publication expires while selection remains valid, forwarding emits the selected synthesized SIP message. Ordinary fragmented UDP continues through datagram reassembly. [Capture and retention](../../internal/pkg/capture/live_fragment_originals.go) and [sender verification](../../internal/pkg/hunter/connection/live_fragment_stream.go).

The terminal processor validates the pinned profile before receipt, reconstructs each fragment group, and verifies that the complete TCP segments cover the exact selected SIP message. It writes the physical records in capture order to unified and per-call PCAP and analyzes one logical product. Isolated native IPv4 and IPv6 tests check the physical bytes and lengths, coalesced-message fallback, and reassembled UDP. Existing live v1 native, relay and reliable command tests continue to pass. [Command kernel test](../../cmd/hunt/live_tcp_originals_linux_test.go), [wire proof](../../internal/pkg/pipeline/grpcadapter/live_fragmented_tcp_originals_test.go) and [processor admission](../../internal/pkg/processor/live_tcp_originals_test.go).

### Native prequeue forwarding refusals

The native retained packet publisher counts one product when the existing initial selection decision refuses its owned envelope. An installed native packet processor makes measured zero available. The stage uses the existing source epoch and saturation marker across native owner changes. Normalization, capacity, cancellation and later handoff retain their own accounting. Selection refusals leave the native legacy drop total unchanged and return the original outcome with the same payload release. [Ownership and stage regression](../../internal/pkg/processor/source/native_processor_test.go).

Sealed native batches and virtual hunter status publish the optional count. The finite capture regression exercises two initial refusals and verifies the retained source epoch through both views and CLI JSON. [Native capture and publication test](../../internal/pkg/processor/local_queue_refusal_test.go).

### Fragmented TCP SIP through finite best-effort relays

Processor registration retains the original finite TCP version 1 offer and adds an optional version 2 capability. Each authenticated relay pins the accepted capability to the active registration and requires delegation for the original hunter. Replay readiness confirms the exact requested version through the terminal before source input starts. Each relay verifies the physical group and logical message before recording and forwarding the original batch. The terminal joins accepted output before replay EOF reaches the hunter. [Upstream registration and readiness tests](../../internal/pkg/processor/upstream/offline_tcp_originals_relay_test.go) and [relay admission tests](../../internal/pkg/processor/offline_tcp_fragment_relay_admission_test.go).

Command tests replay IPv4 and IPv6 through one and two relays, preserving physical bytes, record order, lengths and timestamps in unified and per-call PCAP. An upstream that offers only version 1 keeps the ordinary route available and refuses the version 2 pass before opening replay. [Mixed replay and older-peer refusal](../../cmd/hunt/offline_fragmented_tcp_integration_test.go).

### Fragmented TCP SIP through live best-effort relays

Each processor carries the additive live TCP profile 2 capability in its authenticated packet registration and confirms the exact profile in its origin-scoped stream. The ordinary live TCP profile 1 stays available on compatible registrations. Before the hunter opens capture, each relay checks delegation and confirms the upstream route through the terminal. Each relay independently verifies the mixed original group before handing off the batch. [Registration and readiness](../../internal/pkg/processor/upstream/live_tcp_relay_test.go) and [downstream admission](../../internal/pkg/processor/live_tcp_fragment_relay_admission_test.go).

Live Ethernet command tests run IPv4 and IPv6 directly and through one and two relays. The terminal writes the exact physical records, emits only the selected logical SIP message for coalesced segments, and receives reassembled UDP as an ordinary logical datagram. The intermediate processors leave local packet processing to the terminal. [Isolated command verification](../../cmd/hunt/live_tcp_originals_linux_test.go).

### Fragmented TCP SIP in direct reliable hunter replay

The origin prepares an exact version 2 spool before capture. The terminal signs readiness with the selected TCP version after durable preparation, and the sender verifies the signed version along with the stream echo. Sender and receiver validate the physical group before sequence assignment or custody. A version 1 origin keeps its prepared profile and uses a separate spool for version 2. A terminal prepared for version 2 can recover version 1 custody and continue serving version 1 sessions. The readiness field is specific to canonical version 2 readiness, and existing receipts retain their signing bytes. [Sender checks](../../internal/pkg/hunter/packetforwarding/offline_provenance_test.go) and [receipt scope](../../internal/pkg/packetreceipt/offline_tcp_readiness_test.go).

Command tests verify IPv4 and IPv6 original records, coalesced-message fallback, multiple passes and a reopened version 2 origin with the flag omitted. Terminal custody accounts for the logical products, and signed retirement follows joined PCAP output. The durable stores preserve the original retained bytes and digests across reopen. [Command verification](../../cmd/hunt/offline_fragmented_tcp_integration_test.go) and [durable verification](../../internal/pkg/packetwire/durable_profile_test.go).

### Fragmented TCP SIP through reliable finite relays

Each authenticated relay keeps the base reliable TCP version and pins the additive version 2 capability to its registration. The exact stream requires central scope and delegated origin. The terminal signs readiness for that profile after preparing custody. A relay checks the selected profile and forwards the terminal receipt bytes unchanged. The hunter verifies the terminal’s signature and profile before reading input. Every relay validates the original groups and keeps the selected file products historical. [Relay negotiation](../../internal/pkg/processor/upstream/reliable_offline_tcp_originals_test.go) and [authenticated registration](../../internal/pkg/processor/reliable_offline_tcp_fragment_relay_registration_test.go).

When two relays start together, an authenticated downstream registration that offers a route-dependent fragmented TCP capability waits for the first upstream route to connect or for the configured candidates to be exhausted. This prevents a healthy route from being pinned to version 1 because its upstream handshake was still in progress. A base-only offer can register immediately. A canceled wait leaves the downstream unregistered. [Cold-start registration regression](../../internal/pkg/processor/relay_registration_startup_test.go).

Command tests exercise repeated IPv4 and IPv6 replay, including one and two relays, joined output, and a reopened origin with the prepared version. Exact original records and selected-message fallback reach terminal PCAP. An undelegated route leaves input unopened and the origin spool without an assigned sequence. The intermediate processors hold no local packet custody. [Central command verification](../../cmd/hunt/offline_fragmented_tcp_integration_test.go).

### Fragmented TCP SIP in direct reliable live capture

The origin spool binds the exact live TCP version before capture and reselects it on reopen. A terminal with local custody verifies each physical group before committing the original batch and signs version 2 readiness only after preparing retention. The receiver opens historical batches using their retained version and the verified completing TCP ordinal. Existing live version 1 records and receipts keep their original bytes and digests, and terminal custody supports both live versions alongside file replay. [Signed readiness](../../internal/pkg/packetreceipt/live_tcp_readiness_test.go), [durable receiver verification](../../internal/pkg/packetreceipt/live_tcp_custody_test.go), and [spool recovery](../../internal/pkg/packetspool/live_tcp_originals_test.go).

Isolated Linux Ethernet tests cover IPv4 and IPv6. A restarted hunter confirms signed readiness with the flag omitted, sends exact pending fragment and TCP records, and captures new groups through the kernel filter. Unified and per-call PCAP preserve physical order, record lengths, timestamps and bytes. Coalesced output contains only the selected logical SIP message, and fragmented UDP continues through ordinary reassembly. The terminal checkpoints one product per accepted logical message. [Command verification](../../cmd/hunt/live_tcp_originals_linux_test.go).

### Fragmented TCP SIP through reliable live relays

Each authenticated relay registers the additive live TCP version 2 capability alongside version 1. The stream pins the selected version and immediate registration generation, and each receiver requires delegation for the original hunter. The terminal prepares custody before signing exact readiness. The relays verify the signed profile fields and forward the receipt with the terminal signature intact. The hunter independently verifies that signature and selected version before opening capture. [Registration and selection](../../internal/pkg/processor/reliable_live_tcp_fragment_relay_registration_test.go) and [central stream verification](../../internal/pkg/processor/reliable_live_tcp_fragment_relay_test.go).

Isolated Linux tests run IPv4 and IPv6 through one and two relays, send historical records from a reopened spool, and preserve the original and synthesized records in unified and per-call PCAP. Only the terminal takes custody or writes output. Older peers and undelegated origins keep capture closed and preserve the original sequence and digest of pending records. [Kernel path](../../cmd/hunt/live_tcp_originals_linux_test.go) and [refused routes](../../cmd/hunt/reliable_live_tcp_originals_linux_test.go).

### Email effective configuration

Hunter startup and local effective diagnostics resolve the same email protocol, typed plaintext port lists, body capture setting and per-message byte limit. The report shows the requested settings and their source. It leaves ports outside the selected protocol inactive and applies the preview limit only when SMTP or POP3 body capture is enabled. Message selectors are excluded from the fixed JSON allowlist. Event diagnostics use the native SMTP parser limits and the same forwarding and fallback restrictions. [Startup resolver](../../internal/pkg/hunterconfig/email.go) and [report tests](../../cmd/show/email_config_test.go).

### DNS, HTTP and TLS effective configuration

The DNS report uses the hunter’s typed port selection, explicit UDP-only setting and configured retention limits. Its TCP session limit applies to both forwarding modes and becomes inactive during UDP-only capture. DNS reporting uses the existing shared-port compatibility and native or event validation. The TLS report shares the typed port resolver and validates the applicable native limit or event fallback restriction. The HTTP report shows the configured server ports and session limit from the same values the native and event paths consume. The CLI-only build renders each context locally. [DNS startup](../../internal/pkg/hunterconfig/dns.go), [HTTP startup](../../internal/pkg/hunterconfig/http.go), [TLS startup](../../internal/pkg/hunterconfig/tls.go), and [CLI regressions](../../cmd/show/protocol_config_test.go).

### Policy fences and durable drop accounting

When a published capture or selection policy fault closes admission on the current producer, each concrete refused envelope contributes once to the prequeue refusal stage. The producer releases the envelope and keeps shutdown and retirement counts tied to their own boundaries. [Forwarding fence regression](../../internal/pkg/hunter/forwarding/prequeue_boundary_refusals_test.go).

The reliable spool adds a newly refused packet to the hunter drop total after its loss checkpoint commits. A failed or uncertain checkpoint stops capture with the original storage cause. After reopen, the durable ledger reflects the recovered checkpoint, including a loss that committed before its result became uncertain. [Commit outcome regression](../../internal/pkg/hunter/raw_packet_retention_loss_test.go).

### Native tap original record loss

The active DNS, HTTP, TLS and email tap owners send the number of original records affected by their loss callbacks. The source accounts for these records in the existing drop total and exposes an optional breakdown in the same epoch. HTTP and email clock-progress errors carry zero because they have no original packet input. Each sealed batch keeps a detached copy of its snapshot, and processor status reports its own observation. CLI JSON and the remote Nodes and Statistics views retain measured zero, absence and saturation. [Native accounting](../../internal/pkg/processor/source/native_processor_test.go), [wire and status regressions](../../internal/pkg/processor/queued_boundary_telemetry_test.go), and [remote snapshots](../../internal/pkg/remotecapture/native_analysis_loss_test.go).

### RADIUS effective configuration

The local report and RADIUS capture share strict resolution of UDP ports, durations and transaction association limits. Effective capture ports include 1812 and 1813 and preserve the order of the first occurrence of extra ports. The report preserves requested values and provenance with the same mode applicability as startup. Transaction association rows are inactive in event mode. [Resource resolver](../../internal/pkg/radiusconfig/resources.go) and [CLI regressions](../../cmd/show/protocol_config_test.go).

### Finite VoIP encapsulation isolation

Ordinary hunter and tap file replay derive private SIP and RTP association keys from the file capture context and the verified encapsulation path. Reused call IDs and media endpoints on different paths keep separate selection lifetimes. Same-path IPv4 SIP can still select advertised IPv6 media, and a packet with an independent match qualifies on its own path. Tap retires each private association on the replay clock. Its SIP and RTP PCAP writers group accepted output using the file capture context and public Call-ID. [Hunter command verification](../../cmd/hunt/voip_file_encapsulation_test.go), [tap output verification](../../cmd/tap/voip_file_encapsulation_test.go), and [tap lifecycle regression](../../internal/pkg/voip/processor/tap_file_path_test.go).

### Signed forwarding reservations

The hunter charges its retained proof copy to the existing forwarding pool before allocating it. The envelope holds that reservation through queueing and handoff. Tests admit envelopes from separate interfaces into one pool, hold the first through route replacement, verify the wire proof and recover capacity after release. Finite admission also checks the combined raw record, metadata, proof and batch policy size before waiting. [Envelope regression](../../internal/pkg/hunter/selection_proof_budget_test.go) and [ownership tests](../../internal/pkg/pipeline/forwarding_selection_proof_test.go).

Each incomplete batch reserves the bytes of its signed policy with its first packet. Sealing transfers the same reservation into the queued batch. Restoring a disk batch transfers its policy bytes from the decode credit into a reservation that lasts through settlement. Queue cleanup, sender replacement and durable handoff tests cover both byte ownership and the preserved policy signature. [Forwarding lifecycle](../../internal/pkg/hunter/forwarding/batch_capture_policy_budget_test.go) and [run cleanup](../../internal/pkg/hunter/batch_capture_policy_budget_test.go).

### Finite SMS encapsulation isolation

Ordinary finite hunter and tap SMS producers use the checked encapsulation path for private assembly, transaction and acknowledgment ownership. Reusing the same SMS reference, subscribers or SIP transaction on a second path cannot complete the first path’s keyword match. A complete message on one path forwards its original selected records. The public assembly ID keeps its existing format. [Hunter command verification](../../cmd/hunt/sms_file_path_test.go), [tap command verification](../../cmd/tap/sms_file_path_test.go), and [assembly and lifetime regressions](../../internal/pkg/smsflow/checked_file_scope_test.go).

### Forwarding metadata reservations and encoding

The forwarding pool reserves the encoded size of typed learned capture evidence before the hunter takes its copy. The reservation includes signed candidates and follows the envelope through queueing, memory or disk replay, and settlement. Disk replay transfers this reservation from the decode credit. Authority refusal and failed admission release the reservation before another product can use it. [Evidence budget regressions](../../internal/pkg/pipeline/forwarding_learned_evidence_test.go) and [sender verification](../../internal/pkg/hunter/forwarding/learned_evidence_test.go).

Hunter and tap count an actual typed metadata serialization error at the terminal admission or publication boundary. Capacity refusals and legacy drop accounting use their existing owners. Processor batch reports, status, CLI JSON and the remote views retain measured zero and source epoch independently. A legacy reader preserves the exact signed custody bytes for batches carrying the optional counter. [Hunter classification](../../internal/pkg/hunter/forwarding/metadata_encoding_loss_test.go), [native classification](../../internal/pkg/processor/source/metadata_budget_test.go), and [signed compatibility](../../internal/pkg/packetreceipt/queued_boundary_compatibility_test.go).

### SMS display grouping

The display assembles pending parts under a producer’s supplied assembly ID and keeps distinct groups even when their SIP transaction IDs repeat. Terminal replies update the same group. Late pending metadata leaves retired groups and their displayed text intact. Older records without a supplied ID use existing local assembly. Display aliases have bounded ownership and release on expiry and replay-domain retirement. [Display regressions](../../internal/pkg/types/events_sms_supplied_group_test.go).

### HTTP and TLS selection with truncated captures

The native HTTP parser checks capture lengths in both the decoded view and its original record before accepting bytes for HTTP field selection. An independent raw match can retain a short record without HTTP field evidence. A native tap command test exercises the classic PCAP reader and unchanged complete-record output. The hunter producer fixture also rejects a short match before sealing the complete segmented request. Reconnect and finite replay tests use complete captures for their positive cases. [HTTP admission regression](../../internal/pkg/http/hunter_processor_test.go), [tap command verification](../../cmd/tap/http_native_path_test.go) and [hunter producer verification](../../internal/pkg/hunter/http_ingress_test.go).

Dedicated TLS event framing excludes physically truncated bytes after recording the connection observation. The source clock and connection summaries include the short record. A fully captured retransmission can supply the missing evidence on the same connection. [TLS event runtime tests](../../internal/pkg/eventanalysis/tls_selection_test.go) and [hunter event selection](../../internal/pkg/hunter/tls_event_path_test.go).

The dedicated TLS selection profile advances to `tls-completed-selection-v2`. Recovery tests reopen pending generic and version 1 spools through the new hunter initialization and confirm the stored event and session policy remain intact. Each can drain under its saved profile and rotate to a fresh producer session. [Spool migration regression](../../internal/pkg/hunter/tls_event_recovery_test.go).

### Complete physical records for dedicated TCP events

Dedicated HTTP, SMTP and TLS framing excludes sequence bytes from short physical records after connection accounting. The check uses original capture lengths when a verified recipe yields a complete-looking inner TCP view. Direct, native-envelope and wire tests use plain and VXLAN captures, include the short record in connection counts, and recover the missing prefix from a fully captured retransmission. The actual HTTP hunter and SMTP command tests verify that complete records reach the receiver while short records provide no message fields. [Analysis coverage](../../internal/pkg/eventanalysis/complete_physical_tcp_test.go), [HTTP transport](../../internal/pkg/hunter/http_event_path_test.go) and [SMTP command](../../cmd/hunt/smtp_events_integration_test.go).

The HTTP and SMTP selection fingerprints advance to version 2. Startup preserves version 1 pending events and their policy. Tests reopen the spool, drain under its original profile and bind a fresh producer session. The hunter-only build exercises the same recovery fixture. [HTTP and SMTP migration](../../internal/pkg/hunter/http_event_recovery_test.go).

### Native original conversion attempts

The tap source increments an attempt counter when an original and its analysis representation cannot form a checked packet carrier. Ordinary capture, TCP injection, learned capture and both VoIP policy paths preserve their existing legacy drop accounting. Retained publication leaves lost-record reporting with its analyzer. A single conversion may refer to a group of originals. The source epoch and saturation apply to the attempt count. [Local conversion and ownership tests](../../internal/pkg/processor/source/packet_conversion_test.go).

Virtual hunter status and sealed batches carry their own snapshots. CLI JSON and the remote Nodes, Statistics and received-batch views preserve source availability, including measured zero. Older readers preserve the additive field in signed packet batches. [Capture and status verification](../../internal/pkg/processor/local_queue_refusal_test.go), [wire compatibility](../../internal/pkg/packetreceipt/queued_boundary_compatibility_test.go) and [remote views](../../internal/pkg/tui/components/queued_boundary_refusals_test.go).

### Tap upstream event spool age

The tap startup and runtime use the same strict duration resolver as the hunter, with the tap flag, environment and YAML sources. It preserves the 24-hour default and explicit unlimited zero. Malformed selected values, including nonzero durations below one nanosecond, fail before debug or storage startup. Tests exercise real command preflight, YAML nulls, invalid lower-priority values and the applied processor configuration. [Tap command regression](../../cmd/tap/event_spool_age_test.go).

### Processor scope for legacy raw RADIUS

The processor uses the receiving stream owner for fallback correlation when a packet arrives without a usable typed observation and the capture owner is unverified. It reconstructs the physical path from the original capture bytes and any checked recipe. A verified capture session and epoch can preserve continuity across a reconnect. Tests verify same-stream association, a fresh unverified stream, verified continuity and ordinary packet output with the existing public source identity. [Processor fallback](../../internal/pkg/processor/processor_radius.go) and [ordinary output regressions](../../internal/pkg/processor/processor_radius_outputs_test.go).

### Independently selected short mail originals

The native email path can retain a physically clipped, opaque original admitted by the capture filter when its checked outer IP layer supplies an independent match and no local content selector is mandatory. The bounded mail publication FIFO preserves order and ownership without creating a TCP parser generation or publishing mail fields. A held earlier FIFO record verifies ownership and release across concurrent inputs on two interfaces. Real hunter and tap command tests preserve bytes, captured and wire lengths and time under an IP match. A managed subject rule alone and a mandatory local subject rule supply no permission for the clipped record. [Store regression](../../internal/pkg/email/mail_clipped_original_test.go), [hunter wire output](../../cmd/hunt/email_clipped_original_test.go) and [tap PCAP output](../../cmd/tap/email_clipped_original_test.go).

### Tap upstream event spool byte capacity

The tap command and its runtime resolve the configured upstream event byte limit through the shared unsigned decimal parser. Explicit zero means unlimited and textual leading zeros remain decimal. The tap environment key overrides the selected YAML without inheriting another role’s setting. Invalid text, negative counts, wrong YAML types and overflow fail before debug or storage startup. Tests assert the applied byte value and redacted diagnostics in the tap-only and full builds. [Tap command regression](../../cmd/tap/event_spool_bytes_test.go).

### Tap event packet fallback

The tap command honors explicit boolean flags and the canonical tap environment variable before the selected YAML value. A malformed winning value fails before debug startup. Upstream negotiation and the destination preflight use the same resolution. A verified destination accepts a higher-priority explicit false and continues to refuse true. The opt-in remains available only for unbound memory-only event delivery. [Command and destination regressions](../../cmd/tap/event_fallback_config_test.go).

### Effective configuration for VoIP originals

The effective report resolves fragment, TCP and fragmented TCP original-preservation options only for the VoIP context, matching startup. Other contexts retain the configured value and source, with an unsupported status and null effective value. The CLI-only and full role tests cover default false, explicit overrides and live or replay profiles. [Effective report regressions](../../cmd/show/config_test.go).

### Tap event ingress byte limits

The tap command resolves the receiver WAL and serialized batch limits as decimal counts before debug or storage startup. Explicit WAL zero selects the established 1 GiB default. The batch limit begins at 4 MiB, and both settings are bounded by their destination integer widths. CLI, canonical environment and selected YAML share the same runtime resolution. [Tap limit regressions](../../cmd/tap/event_ingress_limits_test.go).

### Forwarding budget for physical TCP originals

The forwarding pool admits the reconstructed packet, its physical TCP records, captured fragments and prepared metadata as one backing union. Overlapping spans share one charge across pending products. Rejected reservations leave the pool and disk credit intact. A verified decoded group transfers its actual backing from disk credit and returns the unused allowance when the credit closes. [Backing and release regressions](../../internal/pkg/payloadbudget/many_spans_test.go) and [decoded group credit](../../internal/pkg/pipeline/grpcadapter/offline_tcp_originals_test.go).

Finite hunter and tap use the same spans to decide whether selected output can coexist with the current input. Tests verify exact-fit staging and prompt refusal when a product cannot fit alongside its own input. Actual hunter and tap command tests preserve selected physical originals through finite native output, direct and relayed packet forwarding, and reliable custody. [Hunter staging](../../internal/pkg/hunter/forwarding/tcp_originals_payload_test.go), [tap finite accounting](../../internal/pkg/processor/source/finite_payload_test.go) and [distributed command verification](../../cmd/hunt/offline_fragmented_tcp_integration_test.go).

### Tap upstream event choices

The tap command resolves forwarding mode, delivery profile and spool exhaustion before debug startup using the documented role-specific environment variables. The chosen values and the resolved fallback option reach both destination authorization and each protocol’s runtime, including when a lower-priority source selected a different mode. Invalid choices identify the setting and allowed values. Tests cover defaults, expected spellings, precedence and a single validated command snapshot. [Tap runtime and precedence regressions](../../cmd/tap/event_upstream_choices_test.go).

### Physical source of buffered live RTP

The hunter retains the RTP record’s own capture facts while waiting for SIP selection in an explicitly shared mirror domain. A native regression selects a call from an Ethernet SIP interface while forwarding buffered RTP from a raw IPv4 interface. It checks interface and index, framing, original lengths, timestamp, capture scope, bytes and continuing inherited evidence. Both stamped and explicitly supplied originals use the retained owner and release their reservations after forwarding. [Native live RTP regression](../../internal/pkg/voip/live_buffered_rtp_source_test.go).

### Tap event storage configuration

The tap resolves the upstream event spool path, ingress WAL path and ingress profile from their explicit flags, environment and selected YAML before opening storage. The validated spool path is shared by destination authorization and runtime setup. A path can be empty when its storage is unused. Tests reject malformed and null values before debug or managed storage starts and preserve the existing requirements for active event forwarding and reliable ingress. [Command regressions](../../cmd/tap/event_storage_config_test.go).

### Tap TLS events on configured ports

The tap processor owns the configured TLS ports before starting canonical analysis. On port 18443, the actual tap command reassembles a selected ClientHello split inside the TLS record header. Structured TLS output records one hello at its completion timestamp, and the original packet bytes and timestamps remain in PCAP. An unmatched mandatory SNI produces neither selected output nor a TLS event. [Tap command regression](../../cmd/tap/tls_events_integration_test.go).

### Finite TCP SIP at the event receiver

Ordinary finite VoIP event replay verifies each complete TCP SIP contributor group against the captured message and current direct selection. Each contributing record supplies its physical time, direction and byte counts to filtered connection accounting. Coalesced originals shared with unselected messages, incomplete headers and incomplete physical records supply no TCP contribution. A command replay matches the processor’s exact TCP counts, bytes and times alongside selected UDP SIP and RTP from the same file. The receiver accepts only normalized events. [Group validation](../../internal/pkg/hunter/voip_event_selection_test.go) and [command-to-receiver verification](../../cmd/hunt/voip_tcp_events_replay_test.go).

The TCP-capable profile binds its capture and parser settings in its own spool policy. Existing UDP-only pending records retain their original identity and policy on a profile mismatch. Drained storage can rotate to a fresh producer session. [Recovery regression](../../internal/pkg/hunter/event_policy_recovery_test.go).

### Live TCP SIP at the event receiver

Ordinary live VoIP event capture accepts named interfaces with native Ethernet framing. Each contributing record supplies its physical interface, direction, time and byte counts to filtered connection accounting. The original must belong to exactly one currently selected SIP result under the same capture handle and selection publication. The parser and publication queues join before a policy change rotates the event producer. Previously retained events stay bound to the policy that accepted them. [Policy drain regression](../../internal/pkg/hunter/voip_event_policy_drain_test.go) and [original verification](../../internal/pkg/hunter/voip_event_selection_test.go).

The hunter command integration uses a virtual Ethernet pair and an authenticated processor. IPv4 uses memory-only delivery and IPv6 uses reliable delivery. Both verify two exact complete TCP originals, the physical source and capture times, and the absence of inherited-only or mixed coalesced contributions. The receiver accepts only normalized events. [Live command regression](../../cmd/hunt/live_voip_tcp_events_linux_test.go).

### Reasons for capture queue retirement

The hunter records a destination or shutdown disposition when its typed production gate refuses an already-dequeued capture product. Each disposition counts once in the existing capture-queue retirement population and in its optional subset under one source snapshot barrier. The shutdown subset is measured by a reporting production gate. The destination subset requires a reliable raw destination owner. Later output refusals have their own counters. [Forwarding gate regressions](../../internal/pkg/hunter/forwarding/queued_boundary_refusals_test.go) and [collector regressions](../../internal/pkg/hunter/stats/capture_retirement_test.go).

Processor status reports the most recent heartbeat. Received-batch diagnostics retain the independent sealed snapshot. CLI JSON and both remote views preserve measured zero and unavailable values. Signed packet custody retains its original bytes when an older batch omits the fields. [Processor coverage](../../internal/pkg/processor/raw_destination_refusal_telemetry_test.go), [wire compatibility](../../internal/pkg/packetreceipt/queued_boundary_compatibility_test.go) and [remote views](../../internal/pkg/tui/components/queued_boundary_refusals_test.go).

### Selected TCP DNS messages on native tap

The dedicated DNS tap can publish a completed TCP message once using its native reassembly result with packet deduplication disabled. Publication rechecks every captured contributor against its current predicate lifetime and the local domain policy. A coalesced original enters PCAP only when all its messages pass. Packet analysis keeps connection accounting, while the completed DNS result supplies canonical DNS events and tunneling notices. Dedup-enabled capture continues to analyze the originals admitted by that path. [Shared authority regression](../../internal/pkg/hunter/dns_completion_selection_test.go) and [canonical analysis coverage](../../internal/pkg/eventanalysis/native_dns_completion_test.go).

The command on port 15353 covers split and mixed messages, exact original PCAP, and the original timestamp of a UDP tunneling notice captured two hours before the TCP result. The finite source drains admitted earlier raw batches before publishing the borrowed completed result. The final proof rechecks selection after that drain. The drain applies to admitted batches, while raw originals still held by unresolved native graph ownership wait for their own selection outcome. The log coalescer can flush pending UDP and TCP transactions in either order. The command test checks exact membership, physical timestamps, and the order of the messages within their TCP transaction queue. [Tap command regression](../../cmd/tap/dns_events_integration_test.go).

### Tap packet deduplication configuration

Tap resolves its four packet deduplication settings into one checked command snapshot before debug, storage or capture startup. Explicit environment false overrides YAML true. Window zero and both capacity zeros retain the established default values. The supported byte count fits the signed width of the cache budget. Malformed sections, null leaves, nondecimal counts and invalid durations fail with the setting name. The actual DNS command test selects each analysis route through the documented environment switch and checks its structured events and exact original PCAP. [Configuration regressions](../../cmd/tap/packet_dedup_config_test.go) and [command regression](../../cmd/tap/dns_events_integration_test.go).

### Native observation failure and queue retirement

An ordered SMS or native protocol observation error can interrupt tap after it has dequeued the next physical packet. Tap counts that packet once in the existing capture-queue retirement population and returns its payload lease. Timer failures and drain markers carry no packet product. Source status and the sealed snapshot agree on the source epoch and count. Selected output, shutdown, original-record loss and legacy drop fields keep their independent measurements. [Native source regression](../../internal/pkg/processor/source/observation_retirement_test.go).

### Finite tap connection accounting for TCP SIP originals

The ordinary finite VoIP tap passes the retained physical record directory into native event analysis at its existing logical batch acceptance boundary. The analyzer checks file provenance, exact contributor coverage and encapsulation before counting each original once. The reconstructed SIP result continues to drive call selection and call metadata. The processor's packet duplicate claim stays attached to the accepted logical result. [Native analyzer boundary](../../internal/pkg/eventanalysis/native_tcp_originals.go).

The actual tap command writes both contributors to unified and per-call PCAP with exact bytes and capture times. Its structured output contains one filtered partial connection observation with two original packets, exact IP and SIP byte totals and the interval between the two physical captures. The same regression runs with unified and per-call PCAP disabled and verifies the row for an explicit `conn` stream and default log streams. The connection-log-only mode retains whole selected TCP segments through the existing owner. Physical IP fragment groups still require an eligible capture owner. [Tap command regression](../../cmd/tap/voip_tcp_original_events_test.go).

### Observation identity across capture owners

Replayed the same transport tuples across live interfaces, checked VLANs and tunnels, files and capture epochs. IPv4 and IPv6 fragments and TCP SIP segments complete only within their own observation identity. SIP promotion and predecessor ordering, detector caches, DNS and RADIUS correlations, mail buffer leases and native VoIP media retain their respective identities. Generic event analysis preserves source facts through capture marks and uses the scoped flow identity for TCP reassembly and connection grouping. [Fragment namespaces](../../internal/pkg/capture/fragment_namespace_test.go), [SIP queue ownership](../../internal/pkg/capture/sip_priority_buffer_test.go), [detector cache and promotion](../../internal/pkg/detector/file_interface_scope_test.go), [DNS replies and framing](../../internal/pkg/dns/tracker_packet_scope_test.go), [native RADIUS across capture renewal](../../internal/pkg/processor/source/live_capture_boundary_test.go), [mail ownership](../../internal/pkg/email/mail_buffer_store_test.go) and [event identity](../../internal/pkg/eventanalysis/observation_scope_test.go).

The hunter command replay and the native tap replay each retain selected media only in the qualifying encapsulation and file scope. The tap TCP command keeps identical tuples in distinct file inputs. Tests include same-source controls and explicit shared-domain cases elsewhere in the plan. The cross-source checks ran under the race detector with `all,li`, including 24 scope collision cases and eight provenance and ownership cases. [Hunter command](../../cmd/hunt/voip_file_encapsulation_test.go), [tap media commands](../../cmd/tap/voip_file_encapsulation_test.go) and [tap TCP file scope](../../cmd/tap/tcp_file_scope_test.go).

### Live tap connection accounting for TCP SIP originals

The ordinary live VoIP tap passes an attested, already-retained original group through its local source. Source admission rechecks current capture and selection publication before an analyst can use those originals. A group that retires at this boundary keeps its admitted logical packet output while the physical event claim stays uncommitted. The native analyzer checks the retained directory, source handle, activation, times and selected SIP coverage, then counts each contributor once. The reconstructed message still owns SIP selection and call metadata. File replay also carries the source high-water separately from the completing TCP frame's physical timestamp. [Source handoff](../../internal/pkg/processor/source/tcp_injection_selection_test.go), [live event coverage](../../internal/pkg/eventanalysis/native_live_tcp_originals_test.go) and [timestamp regression](../../internal/pkg/voip/tap_replay_provenance_test.go).

The live tap command ran over a virtual Ethernet pair in an isolated network namespace. The fixture verifies exact unified and per-call PCAP and one connection summary with the original TCP count, bytes and timings. Source and analyzer race tests exercise invalid or retired group proof. [Live tap command](../../cmd/tap/voip_live_tcp_original_events_linux_test.go).

### Selected HTTP requests on native tap

The dedicated HTTP tap can publish a selected complete request before its original resolves for PCAP. Captured contributor authority and the local content predicate must still pass at publication. The parser retains bounded final-byte source facts and uses the physical time for the request. Canonical event analysis shares the raw response's connection identity. The raw parser retains request framing for response control, accepted response fields and file observations. Header inclusion follows the shared event policy. This path applies with a local selector, configured event forwarding or structured logs, and deduplication disabled. Subscriber-only activation and deduplication continue to analyze accepted raw packets. [Captured timing and mirror tests](../../internal/pkg/http/request_completion_test.go), [authority checks](../../internal/pkg/hunter/http_request_completion_selection_test.go) and [canonical request/response join](../../internal/pkg/eventanalysis/native_http_request_test.go).

The command on port 18080 writes one structured transaction for the split request and its accepted response. It emits a selected request from a mixed original while PCAP retains only wholly selected originals. The file log retains one response-derived metadata observation. The deduplication control preserves the established raw packet transaction. The per-event test checks the request and response times before the sink joins them. [Tap command regression](../../cmd/tap/http_request_events_integration_test.go).

### Effective hunter event packet fallback

The local CLI shows the configured packet fallback request, its source and whether the selected negotiation profile can use it. Explicit false overrides a file request. The live unbound memory-only generic and RADIUS event profiles can report an effective boolean. Packet, offline, bound, reliable and other dedicated event selections expose inapplicability and refuse explicit true. The report resolves destination configuration shape without opening a pin or disclosing destination identities. Actual transport outcome retains its separate connection diagnostics. [CLI regression](../../cmd/show/event_fallback_config_test.go), [hunter startup comparison](../../cmd/hunt/event_fallback_report_test.go) and [shared resource tests](../../internal/pkg/hunterconfig/resources_test.go).

### Finite TCP SIP connection accounting on the packet receiver

Hunter TCP reconstruction now keeps replay progress attached to the selected SIP product. The receiver verifies the admitted original record group against the completing file observation and the selected SIP message before structured analysis. Each physical packet enters connection accounting with its own time and lengths. Packet receipt, duplicate handling, and SIP call metadata still use the one logical product. The processor retains its existing admitted replay timeline. [Sender provenance](../../internal/pkg/voip/tcp_handler_hunter.go), [prepared physical observations](../../internal/pkg/processor/prepared_tcp_original_events.go) and [event acceptance](../../internal/pkg/processor/prepared_packet_events.go).

The real command replay covers direct best-effort IPv4 and central reliable IPv6 through an authenticated relay. Both produce one filtered connection with two original TCP packets, exact IP and payload bytes, original timestamps and exact output PCAP. The relayed run reports one checkpointed product at terminal custody. [Authenticated packet receiver regression](../../cmd/hunt/offline_tcp_originals_events_integration_test.go).

### Effective TCP SIP settings for VoIP events

The effective report resolves UDP-only through the same typed setting as VoIP startup. The connection cap applies to live and file TCP-capable event readers, and the idle timeout applies to live TCP readers. A request of zero preserves unlimited active connections and a 120-second live timeout. UDP-only event capture and file replay each expose their actual inactive settings. Tests cover both event delivery profiles, precedence of explicit false, malformed input and unchanged packet-mode applicability. [CLI regression](../../cmd/show/config_test.go) and [shared TCP SIP resolver](../../internal/pkg/hunterconfig/tcp_sip.go).

### Qualifying immutable selection and original match lifetimes

The capture and selection tests verify the installed snapshot after matcher-only and kernel changes, refused installation, callback draining and retry. Pending DNS, HTTP, TLS and mail results must retain current authority captured by their own contributing bytes. The queued tap VoIP check applies the same lifetime at its consumer. Direct-match tests keep every overlapping IP and normalized phone predicate, while real hunter and tap commands retain an independent IP match during ambiguous media ownership. [Publication and retry](../../internal/pkg/hunter/capture_publication_integration_test.go), [snapshot attribution](../../internal/pkg/hunter/application_matcher_snapshot_test.go), [native HTTP authority](../../internal/pkg/hunter/http_request_completion_selection_test.go), [complete direct attribution](../../internal/pkg/hunter/attribution_test.go), [hunter ambiguity](../../cmd/hunt/voip_ambiguous_media_integration_test.go) and [tap ambiguity](../../cmd/tap/voip_negotiation_replay_test.go).

Interrupted rule and no-filter lifetimes retire old evidence. Legacy queued identifiers cannot authorize work, and changing destination or relabeling replay data cannot change retained authority. The corresponding queue, spool and processor controls passed with the publication and command cases under the race detector in the `all,li` build. [Selection lifetime](../../internal/pkg/hunter/selection_proof_test.go), [queued evidence](../../internal/pkg/hunter/forwarding/legacy_selection_test.go), [destination journal](../../internal/pkg/hunter/eventspool/destination_test.go) and [receiver provenance](../../internal/pkg/processor/offline_transport_test.go).

### Replay progress with late TCP members

The capture time of the final byte in a SIP message can precede a segment or IP fragment that fills an earlier stream gap. Hunter and tap retain the supplied replay progress through reconstruction and account for the capture times of every retained physical member. The original message's physical completion timestamp remains attached to its selected SIP result. This lets the existing finite wire check validate each physical record against the actual progress of the reconstructed message. [Shared progress projection](../../internal/pkg/voip/packet_provenance.go).

The direct and relayed packet fixtures already exercised this ordering. With the new replay progress field they initially refused the group. After the fix, the IPv4 and IPv6 fragmented fixtures, both packet delivery profiles, tap PCAP and the authenticated connection-accounting receiver regressions passed three times with the race detector. [Fragmented packet replay](../../cmd/hunt/offline_fragmented_tcp_integration_test.go) and [tap replay](../../cmd/tap/fragmented_tcp_originals_test.go).

### Finite TCP SIP fragment records at the event receiver

Ordinary finite TCP-capable VoIP event replay can count a complete fragment group that reconstructs a single independently selected TCP SIP message. The verifier binds every Ethernet record to its file and the exact completing record. The original TCP tuple applies to each member. IP byte totals use each physical header and payload, and TCP bytes use each fragment's proved portion of the segment payload. Connection flags enter accounting once per verified segment. The group supplies normalized connection observations using its physical times and the replay progress already carried by the source. [Checked physical projection](../../internal/pkg/capture/verified_tcp_connection.go) and [connection analysis](../../internal/pkg/eventanalysis/native_tcp_connection.go).

The authenticated hunter command covers both IP families with five interleaved original records, exact IP and TCP totals, original time bounds and a separate coalesced message that cannot contribute. The processor receives only normalized events for this run. Finite version 2 binds the effective fragment settings in its spool policy. A pending version 1 spool keeps its original identity and records, and a drained directory can rotate. [Command regression](../../cmd/hunt/voip_fragmented_tcp_events_replay_test.go), [current selection controls](../../internal/pkg/hunter/voip_event_selection_test.go) and [spool recovery](../../internal/pkg/hunter/event_policy_recovery_test.go).

### Selected SMTP DATA completions on native tap

The dedicated SMTP source publishes one canonical event after a complete selected DATA transaction with captured SMTP approval and terminator. It requires the captured contributors' common current evidence and the local content selector. It charges final-byte capture facts to the native SMTP retention owner. The event carries the accepted envelope addresses and exact terminator timestamp. Canonical SMTP and MIME file analysis apply the configured exposure and bounds. Packet deduplication and independent log body options with different capture bounds keep the accepted raw path. [SMTP completion ownership](../../internal/pkg/email/smtp_completion_hunter.go), [authority and lifetime regression](../../internal/pkg/hunter/mail_completion_selection_test.go) and [canonical path](../../internal/pkg/eventanalysis/native_smtp_completion.go).

The actual SMTP tap command retains exact PCAP while a selected DATA result survives when its `354` reply shares an original with prior unselected control data. It verifies one event per accepted transaction, the original timestamp and accepted recipient, canonical MIME file hashes and the independent preview and deduplication cases. [Tap command regression](../../cmd/tap/smtp_completion_events_integration_test.go).

### Live TCP SIP connection accounting on the packet receiver

A terminal processor with live TCP originals verifies the complete native Ethernet group against the already admitted logical SIP product. Connection analysis counts each physical record with its exact IP and TCP payload lengths and time. The logical packet remains one receipt and one consumer claim. The scope carries the verified capture activation and handle. The receiver verifies IPv4 and IPv6 fragment membership before counting complete mixed groups in the remote live clock domain. The existing logical analysis path handles unfragmented records with timestamps that the live event carrier cannot represent exactly. [Checked receiver projection](../../internal/pkg/processor/live_tcp_original_events.go).

The authenticated gRPC regression rejects the malformed and unauthorized groups before receipt. A valid group yields one logical packet for monitoring, both original records in unified and per-call PCAP, and one filtered partial connection summary with the physical byte totals and timestamps. A second test verifies that identical tuples on two capture handles have independent UIDs and both retain exact counts. [Live receiver regressions](../../internal/pkg/processor/live_tcp_originals_test.go).

The mutual-TLS fragment regression checks both IP families with one unfragmented contributor and two fragments. It verifies exact packet, IP and TCP payload counts and both nanosecond time bounds, one receipt and one monitor product, and exact unified and per-call PCAP bytes. The mirror test observes each group once across distinct capture scopes and checks one deduplication decision per logical product. The receiver regression reported a single connection packet on the previous implementation in each IP family. [Fragment receiver regressions](../../internal/pkg/processor/live_tcp_originals_test.go) and [remote connection observer](../../internal/pkg/eventanalysis/native_tcp_connection.go).

### Qualifying source and received-batch telemetry

Hunter heartbeat and sealing use the same source counter snapshot definitions. A controlled barrier holds a heartbeat while the next batch observes an additional loss and sticky saturation. Replacing the capture buffer or route preserves the source epoch. Native source tests check the same batch and status epoch, measured zero, foreign-source absence and immutable snapshots. Queue owners retain their separate identities, unit and capacity information. A typed zero queue capacity survives transport. [Hunter snapshot barrier](../../internal/pkg/hunter/connection/counter_snapshot_test.go), [native source counters](../../internal/pkg/processor/source/local_counters_test.go) and [native queue owner](../../internal/pkg/processor/packet_holdings_test.go).

Authenticated direct, relay and reliable streams establish the processor's last-received packet batch reports independently of source status. The native tap handoff uses the actual local activation and the processor exposes its own receipt diagnostics. Repeated race runs confirmed current heartbeat, sealed batch, native source, status and topology paths. [Receiver command and ownership regressions](../../internal/pkg/processor/packet_batch_reports_integration_test.go).

### Availability and saturation in remote views

Source reporting qualifies packet totals in remote Nodes, per-processor Statistics and fleet Statistics. An unavailable source is omitted from numerical totals and makes the displayed coverage partial. A contributing saturated counter supplies a lower bound. Compact Nodes preserves measured zero and rounds an approximate lower bound down. A disconnected or unreported period clears its change baseline. Capture-lane gauges display under their typed owner. Heartbeat and received-batch snapshots keep their separate lifetimes. [Compact Nodes rendering](../../internal/pkg/tui/components/nodesview/change_rendering_test.go), [Statistics totals](../../internal/pkg/tui/components/statistics_drop_availability_test.go) and [typed queue gauges](../../internal/pkg/tui/components/packet_queues_test.go).

### Live TCP SIP fragment records at the event receiver

The live TCP-capable hunter event profile retains the verified originals of IPv4 and IPv6 TCP reassembly on named supported Ethernet capture handles. It checks the current capture epoch, policy publication, handle and complete independent SIP selection before publishing connection observations. Physical time supplies timestamps and elapsed connection duration. The native live clock controls retention, including when a hardware timestamp moves by a day. [Live source selection](../../internal/pkg/hunter/voip_event_selection_test.go), [live retention clock](../../internal/pkg/eventanalysis/native_tcp_connection_test.go) and [verified accounting view](../../internal/pkg/capture/verified_tcp_connection.go).

An isolated Ethernet command test covers unfragmented and fragmented groups through IPv4 memory-only and IPv6 reliable event forwarding. Fragmented summaries count five physical records and omit a coalesced selected and excluded message. The processor receives normalized events exclusively. The live version 2 fingerprint binds the configured fragment limits. Pending version 1 journals preserve their bytes and original profile, and a drained directory can rotate. [Live command regression](../../cmd/hunt/live_voip_tcp_events_linux_test.go) and [policy recovery](../../internal/pkg/hunter/event_policy_recovery_test.go).

### Selected TLS ClientHello completions on native tap

The dedicated TLS source publishes a checked complete ClientHello using the TLS record's physical completion time. It requires the local outer-SNI selector and current common authority of the contributing bytes. The event uses the canonical TLS mapper and counts one ClientHello and one observed ECH offer where present. The native source applies the additional projection with configured event forwarding or logs and deduplication disabled. Raw connection accounting and inventory retain their existing path. Unfiltered capture still pairs accepted client and server hellos. [Selection authority](../../internal/pkg/hunter/tls_client_hello_selection_test.go), [completed record](../../internal/pkg/tls/packet_stream.go) and [canonical projection](../../internal/pkg/eventanalysis/native_tls_client_hello.go).

The command on the configured TLS port checks a selected split hello, a selected hello in a mixed original, exact PCAP and physical timestamps, a deduplication control, and one unfiltered client/server structured transaction. The native selector also refuses an unavailable ECH inner name and a predicate removed and re-added after capture. [Tap command regression](../../cmd/tap/tls_client_hello_events_integration_test.go).

### Finite TCP SIP fragment accounting on the packet receiver

For the version 2 finite packet profile, the receiver verifies mixed original segments and fragment records against the selected logical SIP before preparing connection observations. The accounting happens in the already admitted file owner timeline. Each contributor supplies its physical time and lengths, including the continuation fragments' IP bytes. Packet routing, receipt and duplicate admission continue to own the group as one logical product. [Prepared receiver projection](../../internal/pkg/processor/prepared_tcp_original_events.go) and [prepared connection timeline](../../internal/pkg/eventanalysis/native_tcp_connection.go).

The authenticated hunter command verifies five physical contributors and one filtered partial connection for direct best-effort IPv4 and relayed reliable IPv6. The same fixture checks exact unified PCAP, earliest and latest physical times and the TCP and IP totals. In the relayed case the terminal acknowledges one product and the relay performs no local packet work. [Receiver command regression](../../cmd/hunt/offline_tcp_originals_events_integration_test.go).

### Native SIP publication metadata refusals

The native tap counts a concrete captured, injected or policy-selected packet product once when its SIP retention owner refuses the space for publication metadata. The measure uses typed payload or metadata capacity errors. The SIP reservation ledger tracks allocation attempts separately. The terminal normal capture path keeps its existing legacy drop increment, while injection and policy publication preserve their established disposal behavior. [Native source regression](../../internal/pkg/processor/source/sip_metadata_refusals_test.go) and [SIP retention owner](../../internal/pkg/processor/source/sip_retention.go).

The optional counter preserves measured zero, unavailable values, source epoch and sticky saturation through sealed batches and virtual hunter status. Processor status, remote views and CLI JSON carry independent snapshots. Older signed custody inputs preserve their wire bytes when the optional measurement is absent. [Processor and topology coverage](../../internal/pkg/processor/queued_boundary_telemetry_test.go), [wire compatibility](../../internal/pkg/packetreceipt/queued_boundary_compatibility_test.go) and [remote view regressions](../../internal/pkg/tui/components/queued_boundary_refusals_test.go).

### TCP SIP fragment connection accounting on native tap

The ordinary native tap passes the physical fragment directory with its retained TCP SIP packet product. Connection analysis uses the strict verified group and its original live or file timeline. Capture retirement clears the original group and directory together. A group that supports native PCAP alone keeps its PCAP treatment. A checked group supplies one logical consumer claim and exact counts from each physical member. [Native verification](../../internal/pkg/eventanalysis/native_tcp_originals.go) and [handoff tests](../../internal/pkg/processor/source/tcp_injection_selection_test.go).

The command tests cover mixed unfragmented and fragmented records in IPv4 and IPv6, exact unified and per-call PCAP, original timings and canonical connection counts. The live cases used an isolated Ethernet pair and also exercised coalesced message fallback. The focused races cover forged directories and the retired group boundary. [Finite command](../../cmd/tap/fragmented_tcp_originals_test.go) and [live command](../../cmd/tap/fragment_originals_linux_test.go).

### Effective HTTP framing and retention

`show config --effective --protocol http` uses the same typed settings resolver as `hunt http`. It includes the retained-byte budget for packet or event forwarding, the per-message framing limit, and body-preview capture. A disabled preview has an inactive size limit with its requested byte value and source. The allowlist keeps HTTP selectors outside the report. [Typed resolver](../../internal/pkg/hunterconfig/http.go) and [operator reference](../../cmd/show/README.md).

The command tests cover packet and event forwarding in live and offline contexts, an explicit environment `false` over YAML `true`, and rejection of an invalid preview limit without echoing its value. Hunter startup tests assert defaults and precedence across YAML, environment, and flags. [Report regressions](../../cmd/show/protocol_config_test.go) and [startup regressions](../../cmd/hunt/http_config_test.go).

### Effective HTTP event framing preflight

For live and offline event forwarding, `show config --effective --protocol http` passes its resolved ports, framing and retention to the same parser validator used by hunter startup. Excessive header or preview sizes and insufficient retained bytes return an error before writing the JSON report. The tests cover environment overrides and a packet-mode preview size outside the event envelope. [Effective resolver](../../internal/pkg/hunterconfig/http_packet.go), [diagnostics regression](../../cmd/show/protocol_config_test.go) and [hunter preflight](../../cmd/hunt/http_config_test.go).

### Retirement totals across processor reports

Remote Statistics uses the largest retirement count when several processors report the same hunter and counter epoch. A source with multiple measured snapshots and no common known epoch remains visible in processor-scoped detail. The fleet retirement line marks partial coverage when that source is omitted. Unavailable snapshots do not replace measured values. [Statistics renderer](../../internal/pkg/tui/components/statistics_losses.go) and [remote watch guide](../../cmd/watch/README.md).

The regression reproduces duplicate cumulative snapshots from an old and active processor, verifies the source contributes once, and covers different or absent epochs and a stale unavailable report. It also checks that both processor snapshots remain available in the detail view. Existing tests verify measured zero, partial coverage, saturation, and overflow. [Statistics regressions](../../internal/pkg/tui/components/statistics_losses_test.go).

### Packet totals across processor reports

Fleet and processor packet totals use one cumulative snapshot for each named hunter. Statistics compares repeats within a known counter epoch and requires one report to contain the highest captured, forwarded, dropped, capture-lane, SIP-demotion and legacy processing counters together. It uses the same snapshot for packet contribution and the drop-pressure numerator and denominator. Ambiguous source coverage is partial. A saturation marker in an available matching-epoch report remains a lower-bound marker for the source and disables that source's ratio. Individual processor rows retain their observations. [Snapshot selection](../../internal/pkg/tui/components/statistics_drop_availability.go) and [Statistics projection](../../internal/pkg/tui/components/statistics.go).

The regression exercises failover overlap, missing and different epochs, incomparable snapshots, unavailable sources, and sticky saturation across reports. It verifies source coverage, packet totals and the ratio, and confirms that capture-lane and legacy processing counts and load contributions use the same qualified observation. [Fleet regression](../../internal/pkg/tui/components/statistics_drop_availability_test.go).

### Tap debug and VoIP capture preflight

Tap selects the pprof address and non-loopback permission from explicit flags, canonical environment variables and typed YAML before listener startup. A selected empty address preserves the `LC_PPROF_ADDR` fallback. The address and permission tests cover malformed YAML, explicit false and existing loopback checks without binding a listener. [Tap startup](../../cmd/tap/tap.go) and [debug regressions](../../cmd/tap/debug_config_test.go).

Tap VoIP preflight stores one validated selection for UDP-only mode, SIP ports and RTP ranges. Both capture backends consume the same parsed constraints. Checks cover defaults, flag and environment precedence, explicit clearing, malformed input preceding listeners, and a detached startup snapshot. The tap package, LI race regressions, IPv4/IPv6 finite fragmented contributors, and negotiated replay passed. The English, Catalan, and German manuals build with both setting families documented. [VoIP configuration](../../cmd/tap/voip_config.go), [source selection](../../cmd/tap/tap_voip.go) and [startup regressions](../../cmd/tap/voip_preflight_test.go).

### Producer-wide buffered TCP SIP connection limit

Hunter and tap attach one connection-slot owner to the capture run. Observation domains and reassembly shards share the configured positive limit. Each bidirectional buffered SIP connection holds one slot through its last directional worker, including an admitted rearm. Failed retention releases the slot before reporting the refusal. Capacity-sensitive auto-tuning reads the shared owner and individual factory activity remains available. Zero continues to select unlimited connections. [Shared slot owner](../../internal/pkg/voip/tcp_stream_limit.go), [stream admission](../../internal/pkg/voip/tcp_factory.go) and [parser retirement](../../internal/pkg/voip/tcp_stream.go).

The two-domain command regressions exercise a limit of one, refusal without retaining another connection, and reuse after release, including a tap policy generation change. Native tests cover concurrent factories, one remaining directional worker, rearm and retention rollback. The complete VoIP race suite, focused hunter and tap races, and both standalone build tags passed. [Hunter routing](../../cmd/hunt/voip_admission_limits_test.go), [tap routing](../../cmd/tap/voip_admission_test.go) and [stream limit tests](../../internal/pkg/voip/tcp_factory_limit_test.go).

### Strict tap rotating PCAP configuration

All tap commands resolve a single selected rotating-PCAP configuration before debug, capture and output startup. Explicit flags, canonical environment and typed YAML override the existing protocol defaults. The parser checks duration text and size arithmetic. Output directory and pattern now honor selected configuration even when the flag has a nonempty default. File size zero retains the writer's unlimited size behavior. An explicit disable leaves writer-only options inactive. [Rotation resolver](../../cmd/tap/auto_rotate_config.go) and [command preflight](../../cmd/tap/auto_rotate_preflight.go).

Tests exercise all seven command preflight paths, default and explicit enablement, source precedence, detached settings and the signed integer byte boundary. An actual finite VoIP replay writes the selected original fragment records into the configured rotation directory with both flag and environment configuration. [Preflight regression](../../cmd/tap/auto_rotate_preflight_test.go), [settings regressions](../../cmd/tap/auto_rotate_config_test.go) and [PCAP command regression](../../cmd/tap/fragment_originals_test.go).

### Tap detection and command hook preflight

All seven tap profiles resolve centralized detection once before startup. Explicit false disables centralized classification and enrichment. Dedicated native analyzers continue to process their configured protocols. The command tests exercise source precedence, malformed input, prepared values, and real file replay in every profile, including native DNS output with enrichment enabled and disabled. [Detection config](../../cmd/tap/detection_preflight.go) and [command regressions](../../cmd/tap/detection_preflight_test.go).

Tap resolves command executor timeout and concurrency from the documented flag, environment and selected YAML settings. Malformed and unrepresentable values fail before startup. Generic, VoIP and RADIUS outputs use the prepared limits for existing PCAP and call hooks, and DNS consumes the same limits for configured tunneling actions. Explicit zero retains the previous defaults. [Command hook config](../../cmd/tap/command_hook_config.go) and [limit regressions](../../cmd/tap/command_hook_config_test.go).

### Tap empty selection and serving limits

Tap selects the empty-filter policy from an explicit flag, its canonical environment variable, the selected YAML and the default `deny`. The selected operator policy reaches the existing matcher without bypassing active selectors or offline admission checks. The command regressions exercise default and explicit values through preflight and observe the resulting match behavior. [Selection resolver](../../cmd/tap/no_filter_policy_config.go) and [selection regressions](../../cmd/tap/no_filter_policy_config_test.go).

The hunter and subscriber connection limits have the same source precedence. Tap validates unsigned decimal counts before opening listeners or starting capture. An explicit zero retains the existing unlimited ordinary connection setting. Tests exercise selected values, all profile preflight paths, malformed and overflowing CLI counts, and transfer of the prepared limit to the processor configuration. [Serving limits](../../cmd/tap/management_limits.go) and [serving regressions](../../cmd/tap/management_limits_test.go).

### Hunter SIP port list validation

Hunter resolves the explicit CLI value, canonical environment and selected YAML through the same VoIP builder. An empty SIP port or RTP range member fails startup, including under processor media policy. The RTP regression covers YAML, environment and CLI sources, valid surrounding whitespace and the empty-string clear. Exactly empty input still clears the restriction, and whitespace around a valid port is allowed. Tests exercise flag, environment and YAML precedence, the root alias and the resulting BPF on the checked builder. [Port resolver](../../cmd/hunt/voip_config.go) and [input regressions](../../cmd/hunt/voip_config_test.go).

### Dedicated DNS with shared policy and sticky failover

A DNS packet hunter connects over mutual TLS to two processors with snapshots signed by the same authority. The primary selects `first.test` at revision 1. After the primary stops, the backup selects `second.test` at revision 2. The test injects five DNS queries into the hunter capture buffer, waits for each policy transition, and checks the exact selected packet bytes in each processor’s PCAP. When the primary comes back, the backup receives the next selected query. The test exercises the native DNS processor and production hunter and receiver runtimes and passed three consecutive runs under the race detector. [DNS failover regression](../../internal/pkg/hunter/dns_shared_failover_integration_test.go).

### Fragmented UDP connection accounting at the live packet receiver

For a verified live UDP fragment group, the processor counts the contributing IP packets in the connection record. It sums each packet’s IP length and the part of its payload that belongs to the inner UDP application. Consistent IPv4 overlap counts the bytes observed in both packets. VXLAN headers and IP padding stay outside the application byte count. Connection duration uses the earliest and latest contributing timestamps when all are known. If the receiver cannot establish the payload extent, it records the logical datagram and marks the connection partial. [Physical extent tests](../../internal/pkg/capture/verify_live_fragments_test.go).

DNS still receives one query or response per reassembled datagram. The processor checks the flow tuple against the verified bytes before advancing analysis state. Separate VXLAN paths keep separate connection records, and the packet writer receives the original frames. [Receiver tests](../../internal/pkg/processor/live_fragment_ingress_test.go).

### Hunter inactive-call expiration

Dedicated VoIP hunters resolve the inactive-call duration from the environment, selected configuration file or active VoIP profile before starting capture. An explicit zero fails startup. When the setting is omitted, the balanced profile supplies five minutes. The effective configuration report shows the selected duration, nanoseconds and source for both live and offline capture. [Startup validation](../../cmd/hunt/call_expiration_test.go) and [effective configuration tests](../../cmd/show/config_test.go).

Single-domain and interface-scoped trackers expire inactive calls at the configured deadline. Changing the duration changes the VoIP event-spool policy fingerprint for both UDP-only and TCP-capable profiles. [Tracker deadline tests](../../cmd/hunt/capture_protocol_pass_test.go) and [event policy tests](../../internal/pkg/hunter/voip_event_selection_test.go).

### Dedicated VoIP transport in effective configuration

The dedicated VoIP report exposes the selected UDP-only boolean and its source for live capture and file replay. Packet and event forwarding use the capture command’s precedence for the explicit flag, environment, selected YAML and default. An explicit false restores TCP eligibility. The regression compiles the startup BPF and checks UDP and TCP against the reported setting. [Capture filter regression](../../cmd/hunt/voip_config_test.go) and [diagnostic coverage](../../cmd/show/config_test.go).

### Independent overflow in remote packet totals

Remote Statistics qualifies captured packets, forwarded packets and reported drops independently. The load distribution uses an exact captured-packet total. Reported drops per captured record uses sources with a usable capture denominator and displays that source coverage. An overflowing forwarded total leaves a representable capture total and pressure ratio visible. A source that reports drops with zero captured records can overflow the drop total while the ratio for the eligible sources remains available. [Remote render and aggregation regressions](../../internal/pkg/tui/components/statistics_drop_availability_test.go).

### HTTP replay through hunter, processor and native tap

The same Ethernet PCAP runs through the dedicated HTTP hunter with both packet and event forwarding to an mTLS processor, and through native HTTP tap. The test uses a nondefault HTTP port and preserves the exact bytes, lengths, link type and capture time of each authorized original. Hunter packets retain replay provenance and the inherited host filter ID. Both packet outputs include the selected request’s retransmitted prefix and its associated response. Both event paths emit one transaction for that request with its response status and the request’s completion time.

A coalesced original containing a selected and an excluded request stays out of both PCAP outputs while both event paths record the selected request. A physically truncated request, an over-limit header and ambiguous Transfer-Encoding with Content-Length produce neither output. [Command parity regression](../../cmd/hunt/http_command_parity_test.go).

The command regression runs event replay with both memory-only and reliable
delivery. Reliable mode pins the processor destination and uses its event WAL.
It receives the same selected HTTP rows and completion timestamps. After
graceful EOF, the reopened sender spool and receiver checkpoint agree on the
source, producer session and final batch and event sequences. The sender has
retired every offered batch and has no pending records or loss declarations.
[Reliable command and custody checks](../../cmd/hunt/http_command_parity_test.go).

### Fragmented UDP connection accounting at the finite packet receiver

Finite packet replay carries independently verified UDP fragment counts into the prepared event path. The processor checks that the counts belong to the exact file fragment group and that each known contributor time is within the accepted replay progress. Fixed and per-owner replay clocks still advance on the logical completion. Connection records count the physical IP packets and UDP application bytes, while DNS emits one event at completion. Unknown contributor time keeps exact byte and packet totals with partial timing. [Prepared replay regressions](../../internal/pkg/processor/prepared_udp_fragment_events_test.go).

The mTLS receiver verifies and acknowledges one logical product per datagram and writes each original record to PCAP. Tests cover IPv4 and IPv6, including a reassembled VXLAN datagram. [Authenticated replay regression](../../internal/pkg/processor/fragment_originals_replay_test.go).

### SMS resource environment and effective configuration

Native hunter and tap startup recognize their canonical SMS assembly and retention environment values with the normal root configuration. Invalid selected limits fail preflight before debug listeners, capture or stores. Valid values override lower-priority YAML leaves, including null. Command tests verify the resulting owned startup configuration and isolation from other role prefixes and unprefixed environment values. [Hunter preflight](../../cmd/hunt/sms_config_test.go) and [tap preflight](../../cmd/tap/sms_config_test.go).

The dedicated VoIP report uses the same typed settings. It reports the source, unit and applicability of the six limits for both live and offline capture. Pending selection is conditional when it depends on a keyword file whose contents are unknown. Diagnostics keep keyword text and paths out of output and perform no keyword-file I/O. [Report tests](../../cmd/show/sms_config_test.go).

### Definitive application-filter exclusions in source telemetry

The ordinary final matcher on the hunter and tap records definitive exclusions of dequeued input products. A source reports a measured zero after the first verdict with no exclusions. An unexercised path omits the counter. Buffered protocol input, independent RADIUS admission and successful SIP demotion remain outside the exclusion count. The count shares the source epoch and saturation marker and stays separate from queue, revalidation and transport loss. [Hunter verdict tests](../../internal/pkg/hunter/forwarding/application_filter_rejections_test.go) and [tap verdict tests](../../internal/pkg/processor/source/application_filter_rejections_test.go).

The receiving processor keeps the latest heartbeat value separate from the sender’s historical batch snapshot. Status, topology, diagnostic JSON and TUI retain optional presence. The mTLS fixture checks a direct batch, heartbeat updates, legacy omission and signed reliable receipts with a measured zero. [Authenticated receiver test](../../internal/pkg/processor/packet_batch_reports_integration_test.go).

### Fragmented UDP connection accounting in finite native tap

The VoIP tap retains verified UDP fragment groups for terminal connection logging in finite replay, including runs without a PCAP writer. The event path reconstructs the physical scope and checks the file and capture progress before using exact physical packet and byte totals. Logical protocol analysis runs once at completion. The native command tests cover IPv4 and IPv6, a VXLAN inner datagram, an excluded call and a duplicate fragment. Existing PCAP output still writes the selected original records. An untimed PCAPNG fragment retains exact connection counts with partial timing, while the PCAP output path requires physical timestamps. [Tap command tests](../../cmd/tap/fragment_originals_test.go) and [native event validation](../../internal/pkg/eventanalysis/native_udp_fragments_test.go).

### Fragmented UDP connection accounting in dedicated VoIP event forwarding

Ordinary VoIP event forwarding admits reconstructed UDP when the native reader
retained a complete physical fragment group within the capture budget. It
rechecks source, physical group identity, live capture publication, direct
selection and destination authorization before observation. The hunter analyzes
the logical datagram once and uses the verified original packets, IP bytes, UDP
payload bytes and available capture interval in the connection summary. A group
selected only through an existing association cannot produce a summary.
[Hunter admission and selection](../../internal/pkg/hunter/voip_event_selection.go)
and [physical proof validation](../../internal/pkg/hunter/voip_event_udp_fragments.go).

The mTLS receiver observes IPv4 and IPv6 connection events with exact physical
counts and no raw packet products. Finite tests exercise the UDP-only and
TCP-capable profiles, duplicate fragments, incomplete groups, excluded calls
and exact capture time. The native live test exercises both profiles over
isolated veth pairs. A processor filter update shows that a group spanning two
policy publications cannot produce a current connection observation.
[Finite replay tests](../../cmd/hunt/voip_fragmented_udp_events_replay_test.go)
and [live capture test](../../cmd/hunt/live_voip_udp_fragment_events_linux_test.go).

The new policy fingerprints distinguish ordinary UDP-only version 2 from the
live and finite TCP-capable version 3 profiles. The recovery tests verify that
pending records retain the previous policy and bytes. A drained spool can
start the revised profile under a new delivery session.
[Spool recovery tests](../../internal/pkg/hunter/event_policy_recovery_test.go).

### Tap VoIP call completion settings

Tap checks the selected PCAP grace period, duplicate-close TTL and SIP retry
window during command preflight. It passes the selected durations to both the
call monitor and capture routing. Explicit flags override the canonical
environment variables and selected YAML. Existing integer nanoseconds and
duration strings in YAML retain their meaning. Canonical environment values
use Go duration syntax. Nonpositive values select the existing defaults.
Malformed selected values fail before debug, capture or output setup.
[Tap completion configuration tests](../../cmd/tap/voip_completion_config_test.go).

### VoIP event authority in effective configuration

The dedicated VoIP report uses the hunter’s capture-policy resolver and its TCP
event authority check before reporting effective values for live or offline
capture. TCP-capable event forwarding requires ordinary matched signalling and
local media selection. Packet and UDP-only profiles retain their own startup
rules. The policy resolver accepts the canonical environment keys and preserves
the selected YAML aliases. Shared diagnostics use the capture-policy types
available to the standalone CLI build. [Startup parity](../../cmd/hunt/voip_config_test.go)
and [diagnostic parity](../../cmd/show/voip_event_config_test.go).

### DNS, TLS and HTTP configuration environment

The dedicated hunter startup and effective configuration report resolve the
documented `LIPPYCAT_` variables for DNS, TLS and HTTP ports and resources.
Explicit port flags take precedence over the environment, and canonical values
take precedence over the selected YAML. Shared DNS analysis uses the same
dedicated DNS port selection when it falls back to `hunter.dns.ports`. The
regressions exercise startup with malformed lower-priority values and verify
the effective values and environment source in the report. Unprefixed dotted
variables cannot supply these settings. [Startup tests](../../cmd/hunt/protocol_resource_env_test.go)
and [effective report tests](../../cmd/show/protocol_config_test.go).

HTTP startup uses the same canonical lookup for local selectors and keylog
requests. Undocumented dotted aliases cannot set a selector or trigger the
unsupported HTTPS content-mode error. An explicitly requested keylog still
fails during startup with the setting name and without disclosing its path.
[HTTP preflight tests](../../cmd/hunt/http_config_test.go).

### Capture, forwarding, spool and SIP priority environment

Hunter startup and `show config --effective` use documented environment names
for capture and forwarding payload ceilings, the event spool byte limit, the
SIP promotion flow cap and both SIP hint switches. Tests verify the selected
value and provenance, omission, an explicit false hint and an explicit zero
spool limit. Undocumented dotted aliases are ignored. The documented legacy
`PCAP_TIMEOUT_MS` read-timeout name remains accepted.
[Shared startup and report test](../../cmd/hunt/common_resource_environment_test.go).

### Hunter analysis, debug and shutdown environment

Hunter startup uses the documented environment names for non-loopback debug
access, HTTP header enrichment, DNS notices, inventory and SSH analysis. The
DNS notice presence check uses the same lookup as the value resolver, so an
undocumented dotted alias cannot mask the legacy DNS tunneling setting. An
explicit canonical false still disables notices.
[Boolean and fallback tests](../../cmd/hunt/owned_boolean_config_test.go).

The two shutdown timers and the best-effort disk overflow switch use canonical
environment lookup in startup and the effective report. Tests check that
unprefixed aliases leave defaults in effect and that explicit false disables
disk overflow even when it is enabled in the selected file.
[Startup tests](../../cmd/hunt/common_resource_environment_test.go)
and [effective report tests](../../cmd/show/config_test.go).

The overflow directory also uses the documented environment name at startup.
Unprefixed dotted names cannot redirect the store. The checked startup test
exercises the default, a selected file path, a programmatic path, and the exact
environment value. A programmatic null still requires a valid override.
[Directory tests](../../cmd/hunt/boolean_config_test.go).

### Email configuration environment

Dedicated email startup and effective diagnostics confine environment lookup
for protocol, ports and body preview to documented `LIPPYCAT_` names.
Local message selectors use the same lookup at startup and stay out of the
effective report. The tests exercise automatic environment lookup and verify
that legacy unprefixed Viper aliases cannot override file values or defaults.
[Startup tests](../../cmd/hunt/email_config_test.go)
and [effective report tests](../../cmd/show/email_config_test.go).

### Transport checks for VoIP original-preservation diagnostics

For live best-effort VoIP packet forwarding, the effective report now applies
the startup requirement for verified TLS when original preservation is
requested. It rejects plaintext and disabled certificate verification with the
affected setting name. An explicit false override can disable preservation.
The report leaves certificate file checks and peer authentication to startup.
Tests cover all three preservation settings, finite replay, reliable packet
transport and an unsupported protocol context.
[Effective report tests](../../cmd/show/voip_originals_transport_test.go).

### Best-effort overflow file write failures

The hunter counts packet products discarded because an overflow file could
not be created, written or closed. The count is available once the overflow
writer opens and belongs to the source counter epoch. Those products are
already included in queue refusal and legacy drop totals. Capacity refusals and
encoding errors leave the write-failure count unchanged. A collision test
forces an exclusive-create error and verifies exact counts before a successful
spill. [Disk write outcomes](../../internal/pkg/hunter/buffer/write_fault_test.go)
and [forwarding regression](../../internal/pkg/hunter/forwarding/queue_refusals_test.go).

The processor preserves optional presence and keeps each sealed batch snapshot
separate from the latest heartbeat. Monitoring exposes the field in JSON and
the remote Statistics and Nodes views. Older peers and native sources without a
best-effort overflow writer can omit it. The signed-batch compatibility test
verifies that an older decoder can preserve the new field through replay.
[Authenticated telemetry test](../../internal/pkg/processor/packet_batch_reports_integration_test.go)
and [signed-batch compatibility](../../internal/pkg/packetreceipt/send_error_compatibility_test.go).

### Best-effort overflow byte-limit refusals

The hunter counts packet products refused when a best-effort batch would
exceed the configured disk overflow byte limit. The counter shares the source
epoch with queue refusals and legacy drops. A two-product batch that cannot
fit contributes two to each product count and one to the disk buffer's local
batch-refusal metric. The regression checks successful spill, disabled overflow,
write failures and encoding failures separately.
[Sender admission tests](../../internal/pkg/hunter/forwarding/queue_refusals_test.go)
and [buffer capacity test](../../internal/pkg/hunter/buffer/disk_buffer_test.go).

Heartbeats and sealed batches carry their own snapshots. The processor retains
optional presence in status, topology and historical batch reports. CLI JSON
and remote Nodes and Statistics show the source count.
[Authenticated telemetry test](../../internal/pkg/processor/packet_batch_reports_integration_test.go)
and [remote view tests](../../internal/pkg/tui/components/statistics_losses_test.go).

### Metadata reservations during best-effort disk replay

The overflow reader reserves bounded wire input first. Before allocating
detached metadata or removing the disk record, it prices the native summary,
descriptors and `Details` strings alongside packet backing and policy evidence
in the existing forwarding pool. It transfers the charge into the queued batch
and releases it on settlement. A transient shortage leaves the same record
pending. A record that cannot fit settles once with its known product count.

The regression compares the same mixed batch before and after overflow and
tries a second queue admission against the aggregate limit. Follow-up cases
check exact-limit retry, permanent refusal, malformed records and retirement
while a batch waits to send.
[Budget tests](../../internal/pkg/hunter/forwarding/payload_budget_test.go),
[read settlement tests](../../internal/pkg/hunter/forwarding/disk_retirement_test.go)
and [pending retirement tests](../../internal/pkg/hunter/forwarding/pending_retirement_test.go).

### Multipart SMS selection at packet output

With keyword filtering enabled, native VoIP tap carries a bounded proof for
the required contributors through queued multipart output. It rechecks their
selections within one policy publication and keeps withdrawal sticky. The
assembly deadline and conflicts also invalidate a queued group. Tests exercise
actual native UDP capture processing, valid output after normal drain, and
withdrawal while products from the same assembly span multiple batches.
[Native output tests](../../internal/pkg/processor/source/sms_multipart_output_test.go)
and [group ownership tests](../../internal/pkg/smsflow/multipart_output_test.go).

Ordinary local VoIP hunter packet forwarding stores the contributor proofs
through batch seal and the final best-effort send check. Disk overflow carries
the same process-local proof with the batch. Tests use actual producer and
sender paths to revoke one of two independently selected contributors before
seal, after memory queueing, and after disk spill. Healthy controls publish
both originals and their assembled text. Deferred replay preserves ownership,
and terminal errors and close release it.
[Hunter output tests](../../internal/pkg/hunter/voip_sms_group_selection_test.go)
and [overflow ownership tests](../../internal/pkg/hunter/buffer/multipart_selection_test.go).

### Cached multipart SMS responses and reports

After the original products retire, the bounded transaction cache can still
qualify a matching SIP response, RP-ACK, RP-ERROR or retransmitted segment.
Those products carry the same contributor proof through output and inherit the
original assembly deadline. Clean drain releases the cache references, and a
forced abort withdraws the group from queued output.

Tests cover responses and reports that arrive after contributor withdrawal or
are already queued when withdrawal or expiry occurs. An authorized hunter
response reaches the sender after the original products retire. Withdrawing
one contributor then blocks both a queued response and a newly arriving one.
[Controller tests](../../internal/pkg/smsflow/multipart_cached_output_test.go),
[native tap tests](../../internal/pkg/processor/source/sms_late_output_test.go)
and [hunter send tests](../../internal/pkg/hunter/voip_sms_group_selection_test.go).

### Multipart SMS selection in VoIP event forwarding

With SMS keyword filtering and signalling enabled, a dependent event decision
inherits the earliest deadline of the original multipart contributors. The
scoped original transaction also supplies the report's current eligibility.
The connection summary retains already accepted packets. The mTLS fixture
submits two selected parts and an RP-ACK. A SIP reply one nanosecond before
the deadline yields four packet observations. At the deadline or after a
conflicting retransmission, the summary ends at the RP-ACK and contains
three. Each run receives one connection event and zero raw packets.

The reliable analysis fingerprint identifies the revised keyword-selection
behavior. Recovery preserves pending events under their original fingerprint.
A drained spool can start a new session. The tests also cover reports waiting
when multipart selection completes, standalone SMS lifetimes and independent
capture scopes with identical SIP identifiers.
[Actual command tests](../../cmd/hunt/sms_event_lifetime_test.go),
[controller tests](../../internal/pkg/smsflow/clock_test.go),
[recovery tests](../../internal/pkg/hunter/event_policy_recovery_test.go)
and [operator upgrade instructions](../../cmd/hunt/README.md).

### Disk overflow selection proof retention

Best-effort disk overflow reserves forwarding metadata for its proof
directory. A successful write adopts the proof credits already held by the
packet queue. The buffer makes a separately funded detached copy when a
caller supplies a borrowed proof. Replay transfers each packet's proof and charge
after verifying the file contents and successfully removing the record.
Failed writes preserve the forwarding owner's charge while rejected reads
and retirement release the disk owner's charge and multipart references.

The regressions show that pressure from independent owners preserves the
record for retry. A head record whose prefix or native metadata cannot fit
alongside the disk buffer's retained proofs settles once with its known
packet count. The following record can then replay. Other cases verify exact
fit, withdrawal, tampering, failed unlink and zero outstanding charge after
final release.
[Disk sidecar tests](../../internal/pkg/hunter/buffer/selection_sidecar_test.go),
[forwarding budget tests](../../internal/pkg/hunter/forwarding/payload_budget_test.go)
and [multipart custody tests](../../internal/pkg/hunter/buffer/multipart_selection_test.go).

### Local selection proof retention from forwarding admission

Ordinary memory batches and finite replay reserve local selection proof
descriptors, logical token maps and detached filter IDs with their packet
backing. The queue retains that credit after the native selection callback
releases its own work. The native tap coexistence check accounts for the
proof and shared backing before waiting for forwarding space.

Exact-limit tests admit one packet and its entire proof, reject the same
product one byte below that allowance, and verify release after handoff or
disposal. Overflow writes transfer the existing credit on commit. Rejected
writes and mismatched pools preserve the original owner. Reduced RADIUS
proofs and multipart group ownership also survive the transfer.
[Forwarding admission tests](../../internal/pkg/hunter/forwarding/local_selection_budget_test.go),
[disk transfer tests](../../internal/pkg/hunter/buffer/selection_sidecar_test.go) and
[native tap coexistence tests](../../internal/pkg/processor/source/finite_payload_test.go).

### Retained filter attribution in packet queues

Hunter and native tap queues reserve space for each retained filter-ID entry
in the matched, direct and inherited lists. Matching entries can share text
with the queue's detached proof or with another entry. Exact-fit batches can
still seal and send. When revalidation withdraws a filter, the next boundary
returns the allowance for its removed entries. If a new projection cannot
fit, the forwarding source records a metadata capacity refusal.

Disk replay verifies the stored record and its selection proof before using
that proof to price the decoded lists. Temporary pressure preserves the
record for retry. A record that cannot fit even after independent owners
release their allocations settles once and lets the next record advance.
Tests verify exact-fit admission and blocked send, withdrawal, separate
capacity refusal, and finite tap coexistence with retained input bytes.
[Queue tests](../../internal/pkg/hunter/forwarding/local_selection_budget_test.go),
[replay tests](../../internal/pkg/hunter/forwarding/payload_budget_test.go)
and [native tap tests](../../internal/pkg/processor/source/metadata_budget_test.go).

### Retained RADIUS observations in packet queues

Hunter and native tap reserve the detached RADIUS message and attribution
before giving it to the forwarding queue. A shared physical frame is charged
once through its backing owner. The capacity tests admit the decoded packet at
its exact limit and reject it one byte below that limit. They also verify finite
input coexistence, rollback on metadata failure and release after disposal.

Disk replay validates and funds each decoded observation before removing the
stored batch. External pressure leaves the file retryable. If the record
cannot fit by itself, it settles once with its packet count. An invalid RADIUS
annotation follows the existing raw packet admission policy.
[Hunter queue and disk replay tests](../../internal/pkg/hunter/forwarding/radius_observation_budget_test.go)
and [native tap tests](../../internal/pkg/processor/source/metadata_budget_test.go).

### Best-effort disk replay source metadata

Best-effort replay funds retained source identifiers and interface names before
removing a disk record. One backing allocation shares repeated text across a
restored batch. A temporary refusal preserves the record, an exact-fit retry
reads it, and an impossible record settles its known packet count once.
Retiring one selected product leaves the source text funded for the other
products until their batch settles. Live source strings belong to their
configuration or capture owner.
[Disk replay and live ownership tests](../../internal/pkg/hunter/forwarding/disk_source_budget_test.go).

### Queued direct RADIUS filter withdrawal

At a queued output boundary, a directly attributed ordinary RADIUS packet
whose verified filter lifetime was withdrawn counts once as a selection
rejection. Mixed task or inherited evidence, protected capture and damaged
proofs retain the generic queued-boundary classification. The regression
uses a captured Access-Request and compares the heartbeat with the next
sealed batch. It verifies one legacy drop, zero batch queue refusals and
the same stage counts in both reports.
[Queued withdrawal tests](../../internal/pkg/hunter/forwarding/radius_withdrawal_test.go).

### Queue refusal, shutdown, retirement and selection counters

New consumers use the measured batch queue refusal field. The mixed legacy
total stays available to older peers. Successful spill and SIP demotion are
outside the loss count. A queued packet can instead settle as a shutdown
discard, manager retirement or ordinary selection rejection, with the
reported stage kept separate from actual queue refusal. Ordinary selection
rejection includes verified filter withdrawal and other revalidation failures.

Race tests verify successful spill, the shutdown cutoff, retirement across
route replacement, RADIUS filter withdrawal, and the exclusion of SIP
demotion from processor and remote loss diagnostics.
[Queue tests](../../internal/pkg/hunter/forwarding/queue_refusals_test.go),
[shutdown tests](../../internal/pkg/hunter/forwarding/pending_retirement_test.go),
[route replacement tests](../../internal/pkg/hunter/forwarding/retirement_test.go),
[processor reception tests](../../internal/pkg/hunter/connection/manager_test.go)
and [remote statistics tests](../../internal/pkg/tui/components/statistics_buffer_pressure_test.go).

### SIP party identities in operational logs

Hunter UDP and TCP match messages, matched-buffer diagnostics, and processor
and tap call identity updates omit SIP `From` and `To` addresses. Missing-party
warnings identify the empty fields. Captured packets and call views retain the
available addresses. The regressions check both logger output and the selected
packet or call record using synthetic identities.
[Hunter tests](../../internal/pkg/voip/sip_party_diagnostics_hunter_test.go),
[buffer and call aggregation tests](../../internal/pkg/voip/sip_party_diagnostics_test.go)
and [manual](../manual/src/part5-advanced/security.md#call-id-sanitization).

### Remote Nodes display labels

The remote Nodes tree, table and graph render received labels as single-line
text before fitting them to the view. This covers identities, hostnames,
addresses, interface names, node type labels and unreachable reasons. The
graph and tables use the original IDs and addresses for selection and
commands. The regression checks multiline input, aligned rows and graph
hit-testing.
[Nodes rendering tests](../../internal/pkg/tui/components/nodesview).

### HTTP packet framing in effective configuration

Dedicated HTTP packet startup and `show config --effective --protocol http`
use the same stream settings, framing reservation and fixed processor
workspace check. Both reject a byte budget at or below the combined
reservation. The report applies the check to live and offline capture,
including in the CLI-only binary. It derives the reservation from the same
descriptor layouts as the native owner on the target architecture. The CLI
binary excludes the native HTTP capture handlers.
[Effective configuration tests](../../cmd/show/protocol_config_test.go) and
[startup validation tests](../../cmd/hunt/http_config_test.go).

### Canonical hunter API key source

Hunter startup uses the explicit `--api-key` flag, then
`LIPPYCAT_HUNTER_API_KEY`, then the selected `hunter.api_key` configuration.
Omission leaves the credential unset. An explicit empty or invalid value
returns a validation error without echoing the credential. The regression
enables root-style automatic environment lookups and verifies that bare or
prefixed dotted aliases cannot supply a credential or mask the selected YAML.
[API key precedence tests](../../cmd/hunt/security_test.go).

### VoIP original preservation environment

VoIP startup and effective configuration use the documented environment
variables to enable fragment-original and TCP-original preservation. With
only undocumented dotted aliases present, both options use their disabled
defaults. An explicit `false` in the canonical variable overrides YAML
`true`. The CLI and startup regressions also cover explicit flags and the
transport restrictions on the original output profiles.
[Startup tests](../../cmd/hunt/offline_config_test.go) and
[effective report tests](../../cmd/show/voip_originals_transport_test.go).

### Native TLS packet retention in effective configuration

For `--protocol tls` in packet mode, the reassembly byte setting reports the
`hunter_tls_packet_retention` scope. The native TLS owner uses that allowance
for originals, reassembly and selection evidence. The effective value and its
source remain visible for live capture and file replay. The regression checks
dedicated TLS and common configurations in both forwarding modes.
[Effective configuration tests](../../cmd/show/protocol_config_test.go).

### Direct RTP when media ownership changes during admission

The local UDP RTP producer rechecks the original endpoint and call lifetime
after matching a direct packet predicate. It takes the Call-ID, inherited
filter IDs and their proof from the same owner check. A competing call leaves
the original RTP packet independently selected with its direct IDs and
clears the call association. The regression introduces the competitor during
direct matching and checks exact bytes, RTP metadata and filter evidence.
Unique and inherited-only control cases verify both outcomes.
[Producer regression](../../internal/pkg/voip/hunter_local_selection_test.go).

### Native tap inactive-call expiry

Native VoIP tap loads the configured inactive-call timeout before opening
capture. It applies the same duration rules as the hunter and uses its native
30-minute default when the setting is omitted. This configuration controls
call associations independently of completion grace and writer timeouts.

A command replay with a two-second timeout retains the selected RTP packet
one nanosecond before the deadline and expires the association at the
deadline. With the setting omitted, the replay retains the packet at two
seconds. Preflight tests check the selected YAML alias, environment priority,
and rejection of malformed and zero durations.
[Native tap command and preflight tests](../../cmd/tap/voip_call_expiration_test.go).

### Dedicated DNS analysis loss in packet mode

The optional `dns_analysis_lost_original_records` counts unpublished originals
lost in the dedicated DNS packet owner once. An installed reporting owner
can report zero. Event-only sources omit the field. The collector records DNS
analysis incidents separately, and the original-record count has its own
heartbeat and sealed-batch snapshots. Older hunters could include this count
in `queue_losses`.

The regressions expire a retained TCP original and verify the resulting
source and sealed-batch counters. Refusing UDP decode workspace counts an
unpublished original once. An independently published original and a valid
policy nonmatch contribute zero. Processor reports and remote diagnostics
preserve the distinction between absent and measured-zero values.
[DNS packet owner tests](../../internal/pkg/dns/packet_processor_test.go),
[hunter pipeline tests](../../internal/pkg/hunter/dns_native_path_test.go) and
[processor batch reports](../../internal/pkg/processor/packet_batch_reports_integration_test.go).

### Native tap capture loss and shutdown disposal

The processor's virtual hunter uses the native tap's regular and SIP
capture-lane failures plus the upstream capture stage count to report
`capture_losses`. The regression abandons one selected packet at shutdown
and observes one shutdown discard and one legacy drop with zero capture
loss. Independent cases verify each capture lane, upstream loss and
saturation.
[Virtual hunter regression](../../internal/pkg/processor/native_capture_loss_test.go).

### Native loopback originals through finite hunter replay

Finite replay retains the explicit effective `DLT_NULL` link type from the
file reader through packet transport. Its numeric value is zero. The capture
adapter only infers framing for packets that lack file provenance.

The generic hunter command replays a loopback file over mutual TLS to the
processor, which writes the same loopback header, captured bytes, original
length and nanosecond timestamp. The processor accepts one product. The adapter
tests also verify exact wire provenance and legacy framing inference.
[Command and PCAP regression](../../cmd/hunt/offline_null_link_test.go) and
[capture adapter tests](../../internal/pkg/pipeline/captureadapter/link_type_test.go).

### Native live loopback originals at processor PCAP sinks

An intact native original with a zero-step packet-view recipe declares
`DLT_NULL` even though its link field is zero. The capture adapter preserves
that declaration. Upgraded unified, session and rotating PCAP sinks write the
physical link type, captured bytes, lengths and nanosecond timestamp from
that record. An unspecified zero from a legacy packet still uses Ethernet
fallback.

The regressions serialize a native capture fixture, check packet-view profile
admission and inspect the resulting PCAP files. They also check rejection of
invalid recipe headers. Receivers need the updated sinks to record these
originals with the declared link type.
[Capture adapter tests](../../internal/pkg/pipeline/captureadapter/link_type_test.go) and
[processor sink tests](../../internal/pkg/processor/exact_pcap_consumers_test.go).

### Live packet views in remote monitoring

A remote monitor uses the validated live packet view to display endpoints and
keeps the physical record for export. The subscriber test covers a declared
`DLT_NULL` frame and a VXLAN frame with different inner and outer endpoints.
Each yields one displayed product. Each saved PCAP retains the physical link,
bytes, lengths and nanosecond timestamp. A legacy zero with no recipe still
uses Ethernet. Invalid recipes fail conversion. An opaque view retains its
physical record and supplies no typed inner endpoints or SIP and RTP state.
The live call cache uses the same SMS result as the packet display. A declared
loopback `MESSAGE` fixture yields one displayed product and one call packet
with the same SMS text.
[Remote subscription and PCAP tests](../../internal/pkg/remotecapture/live_display_export_test.go),
[SMS and call-cache tests](../../internal/pkg/remotecapture/sms_test.go) and
[remote watch manual](../manual/src/part4-administration/watch-remote.md#packet-view).

### Original identity across supported capture profiles

Native capture and file replay count original records at the reader boundary.
Filtering, queue refusal and derivation have separate observations. File input
retains each source and physical record position through packet processing.
Packet-view recipes and explicit representation types identify the decoded
view used for analysis or selection. Existing direct and relayed receiver
tests verify the physical bytes, link type, captured and wire lengths and
timestamp at the output boundary. Classic PCAP export requires physically
representable records and one link type.
[Hunter capture counts](../../internal/pkg/hunter/original_record_test.go),
[file reader tests](../../internal/pkg/hunter/capture/offline_integration_test.go),
[wire representations](../../internal/pkg/packetwire/offline_provenance_test.go)
and [processor exports](../../internal/pkg/processor/pcap/offline_output_test.go).

A receiver can record one logical packet product and write several verified
physical original records. Connection accounting counts each physical input
in a verified fragment group, and DNS consumes the reassembled datagram once.
Native tap retains file ownership when several inputs reuse tuples or fragment
identifiers. Remote monitoring uses the received analysis view and saves the
physical framing of supported records.
[Direct and relayed packet receiver](../../cmd/hunt/offline_tcp_originals_events_integration_test.go),
[live fragment receiver](../../internal/pkg/processor/live_fragment_ingress_test.go),
[finite fragment receiver](../../internal/pkg/processor/prepared_udp_fragment_events_test.go),
[native tap replay](../../cmd/tap/fragmented_tcp_originals_test.go) and
[remote subscription and PCAP tests](../../internal/pkg/remotecapture/live_display_export_test.go).

### Matched originals in native protocol publishers

Dedicated HTTP and email count each retained native original when forwarding
accepts it into staging. DNS and TLS record their matches at the same
boundary. Counting before the batch can seal makes the cumulative match count
available in a size-one batch and in source heartbeats. Tests verify a selected
HTTP request, SMTP originals with overlapping rules, admission retry after
temporary pressure and a refused product. Successful RPC handoff retains its
own count.
[HTTP and source tests](../../internal/pkg/hunter/http_ingress_test.go),
[email reception tests](../../internal/pkg/hunter/mail_selection_path_test.go)
and [finite admission tests](../../internal/pkg/hunter/forwarding/finite_retained_payload_test.go).

### HTTP, email and TLS packet analysis loss

Dedicated HTTP, email and TLS packet producers report the cumulative number
of unpublished originals lost during native analysis as
`packet_analysis_lost_original_records`. A reporting source can publish zero.
Heartbeat samples and sealed batch snapshots share the source counter epoch
and saturation marker. An incident with no lost originals increments the
analysis incident count. `queue_losses` reports event dispatcher and sink
losses.

A short HTTP frame followed by a selected frame verifies the original loss
in both heartbeat and sealed batch diagnostics. A native SMTP STARTTLS test
verifies that packet-only analysis loss stays out of the event queue count.
TLS tests verify availability and saturation. Processor status and received
batch views preserve the two source observations independently through CLI
JSON and remote monitoring. The compatibility tests verify optional
availability and the integrity of signed retained batches.
[HTTP tests](../../internal/pkg/hunter/http_ingress_test.go),
[SMTP tests](../../internal/pkg/hunter/mail_native_starttls_test.go),
[TLS tests](../../internal/pkg/hunter/tls_native_path_test.go),
[processor integration](../../internal/pkg/processor/packet_batch_reports_integration_test.go)
and [signed replay tests](../../internal/pkg/packetreceipt/send_error_compatibility_test.go).

### Generic live packet capture with sticky relay failover

The generic `hunt` command captures on an isolated veth pair and sends
best-effort packet batches over mTLS through two alternative relays to one
terminal processor. Both relays have delegation for the original hunter. The
fixture sends one frame through the primary, waits for healthy capture on the
backup after stopping the primary, and sends two more frames through the
backup. The backup remains active after the primary returns. The terminal
reports the original source and actual ingress relay for each accepted batch,
and terminal PCAP contains each frame exactly once and in order.
[Live CLI regression](../../cmd/hunt/generic_relay_failover_linux_test.go).

### Dedicated live HTTP with sticky failover

The live `hunt http` command captures on an isolated veth pair and forwards
best-effort originals over mutual TLS. Two processors select different HTTP
hosts. The primary receives the split request for its host. The backup selects
its own host after failover and keeps receiving after the primary returns.
The receiver reports the expected inherited filter IDs, and both PCAP files
contain the exact selected segments. The fixture also injects requests for the
other host before and after the policy changes.
[Live HTTP command test](../../cmd/hunt/http_sticky_failover_linux_test.go).

### SMTP replay custody at the processor

Dedicated SMTP file replay sends the same synthetic transactions to a real
mTLS processor in memory-only and reliable event modes. Each profile logs
one completion for each selected SMTP transaction and receives zero raw packets.
The reliable test reopens the sender spool after EOF and compares its source,
producer session, signed destination and retired positions with the receiver's
durable checkpoint. The sender has zero pending records and losses.
[SMTP command test](../../cmd/hunt/smtp_events_integration_test.go) and
[durable position assertions](../../cmd/hunt/http_command_parity_test.go).

### TLS replay custody at the processor

Dedicated TLS file replay sends selected ClientHello events to a real mTLS
processor in memory-only and reliable modes. The processor logs each admitted
hello with the original hunter ID, connection ports and completion timestamp.
It receives zero raw packets. Reliable mode matches the durable sender
positions to the receiver checkpoint after EOF.

In best-effort packet mode, the selected TCP segments inherit the SNI filter
ID from the reconstructed ClientHello. The receiver and its saved PCAP preserve Ethernet
framing, exact bytes, lengths, order and capture timestamps.
[TLS command test](../../cmd/hunt/tls_command_events_test.go).

### Dedicated DNS command input shapes

The packet and both event forwarding profiles read the same replay capture.
It includes every byte boundary in a two-segment TCP query, a selected-looking
query without a SYN followed by a valid generation on the same tuple, a blocked
name, an identical tail retransmission, an invalid DNS label, and an incomplete
query at EOF. Coalesced messages with different selection outcomes only
deliver the selected event. A fully selected frame delivers both events and
one original. The configured session limit refuses a new flow while incomplete
queries occupy every slot. Advancing replay time frees capacity for that tuple.
The packet receiver checks the exact originals. Both event receivers check the
transaction, flow and completion time for each selected query. All three paths
passed twice under the race detector. [DNS command test](../../cmd/hunt/dns_command_events_test.go).

### Dedicated RADIUS command input shapes

The UDP replay tests include a short captured frame, a short declared RADIUS
message and a malformed final attribute after a target username. An ambiguous
response follows two competing same-tuple requests, one directly selected.
Only that request and a subsequent independent selected pair reach the packet
receiver and native tap PCAP. Unrestricted event output distinguishes ambiguous
correlation from per-key capacity suppression. The reliable custom-port event
path preserves the independent selected association and excludes the uncertain
response. These command paths passed twice under the race detector.
[Packet and tap comparison](../../cmd/hunt/radius_command_replay_test.go) and
[event selection and capacity](../../cmd/hunt/radius_local_event_selection_test.go).

### Dedicated mail command input shapes

The combined-mail packet command and both SMTP event profiles use the same
SMTP exchanges. They include a complete subject, every interior split of the
subject and matching-subject inputs with missing, rejected or malformed
multiline DATA approval. A valid multiline approval and two short-header
transactions verify ordinary selection before and after the oversized header.
The oversized transaction exceeds the native and event parser allowances.
The packet receiver checks the exact contributing originals and policy IDs.
The event receivers check the complete set of accepted client ports. The
reliable test also checks the receiver checkpoint and sender retirement. The
SMTP event file retains its truncated, STARTTLS and selection controls.

The combined packet command also exercises POP3 subject and dot-terminator
splits and IMAP literal framing and content splits. Incomplete POP3 and IMAP
responses are rejected. The complete exchanges and their segmented variants
produce the exact original contributors. Both protocols use packet mode.
The command tests passed twice under the race detector.
[Combined mail packet test](../../cmd/hunt/email_all_command_packets_test.go)
and [SMTP event test](../../cmd/hunt/smtp_events_integration_test.go).

### Hunter behavior setting sources

The checked configuration and effective report tests assert selected values
and provenance before runtime. Each setting uses its documented command
surface and canonical environment variable. The offline source test preserves
the argument order and duplicate paths when selecting CSV environment values
and when repeated file flags override them.

| Setting | Command and projection evidence |
| --- | --- |
| Empty selection and snaplen | [Default, precedence, runtime projection and bounds](../../cmd/hunt/offline_config_test.go), [live snaplen](../../cmd/hunt/resource_config_test.go) and [effective report](../../cmd/show/config_test.go) |
| Capture payload and SIP priority | [Capture payload](../../cmd/hunt/capture_payload_config_test.go), [false and empty SIP overrides](../../cmd/hunt/sip_priority_config_test.go) and [runtime and diagnostics comparison](../../cmd/hunt/reconstruction_report_test.go) |
| Shutdown and SLOW | [Both shutdown timers](../../cmd/hunt/shutdown_config_test.go), [SLOW precedence](../../cmd/hunt/resource_config_test.go) and [omitted SLOW and capture defaults](../../cmd/hunt/reconstruction_report_test.go) |
| Event spool age and destination access | [Age and unlimited zero](../../cmd/hunt/event_spool_config_test.go), [omission and explicit destination intent](../../cmd/hunt/packet_destination_config_test.go) and [durable destination access](../../internal/pkg/hunter/packet_destination_startup_integration_test.go) |
| Offline inputs, pace, repetitions and reader limits | [Ordered sources and pace](../../cmd/hunt/offline_config_test.go), [finite repetitions](../../cmd/hunt/offline_repeat_test.go), [reader limits](../../cmd/hunt/offline_reader_limits_test.go) and [effective report](../../cmd/show/config_test.go) |

### DNS replay custody at the processor

Dedicated DNS file replay delivers selected completed TCP queries to a real
mTLS processor in memory-only and reliable event modes. The processor logs
each query with its original hunter, transaction ID, connection ports and
completion timestamp. It receives zero raw packets.
Reliable mode matches the durable sender positions and receiver checkpoint.
[DNS command test](../../cmd/hunt/dns_command_events_test.go).

### Combined mail replay through the packet receiver

`hunt email --protocol all` replays completed SMTP, POP3 and IMAP exchanges
over mutual TLS. The processor receives selected originals with the expected
mail metadata and inherited filter IDs. An additional completed SMTP exchange
has an unselected subject. The processor PCAP preserves the selected Ethernet
frames, capture order, lengths and timestamps.
[Combined mail command test](../../cmd/hunt/email_all_command_packets_test.go).

### RADIUS replay through the packet receiver

Dedicated RADIUS replay sends the selected Access-Request and Access-Accept
over mutual TLS and excludes a valid unrelated request. The processor
preserves the original frames, input provenance, lengths and timestamps. It
reconstructs the request and response association from the imported bytes
using its own observation identities.

Native `tap radius` runs the same capture and managed username selector. Its
PCAP contains the same selected originals in the same order, with Ethernet
framing, captured and wire lengths and nanosecond timestamps. The local RADIUS log
reports the same message codes, identifiers and directional tuples, and
links the Access-Accept to its own request identity. Both routes exclude the
other request.
[RADIUS command test](../../cmd/hunt/radius_command_replay_test.go).

### Native RADIUS event selection and reliable recovery

Dedicated RADIUS event forwarding uses the capture-owned observation and
transaction state. Physical capture and destination admission precede that
state update. An explicit local username filter excludes a valid unrelated
request even when the empty-filter policy permits unfiltered output. A
separate complete managed RADIUS group can select independently. Transport
reconnect retains physical ownership, and source reopen retires it.

A local mTLS receiver verifies the unrestricted and exact-username cases,
and receives an associated request and response on a configured UDP port
under reliable custody. Event runs receive zero raw packets. The reliable
spool matches the receiver's durable checkpoint, and a recovery regression
refuses pending records with the prior analysis profile while preserving
those records. All configured association limits appear in the report for
live and offline dedicated RADIUS events.
[Command test](../../cmd/hunt/radius_local_event_selection_test.go),
[admission tests](../../internal/pkg/hunter/radius_event_capture_test.go),
[recovery tests](../../internal/pkg/hunter/radius_event_config_test.go) and
[report tests](../../cmd/show/protocol_config_test.go).

### Observed TCP SYN for dedicated DNS event selection

Dedicated DNS event forwarding admits TCP DNS messages to domain selection
after observing a SYN for their stream generation. Midstream input still
contributes to independent connection accounting. An mTLS command test sends
a selected name before a SYN, then a later stream on the same tuple with a
SYN. The processor logs one DNS event from the later stream, with the original
completion time, and receives zero raw packets in both delivery profiles.

TCP-capable reliable forwarding uses `dns-completed-selection-v2`. The spool
test rejects pending v1 records and preserves their contents. An empty store
can switch to v2. The UDP-only profile uses the original v1 fingerprint.
[Real command tests](../../cmd/hunt/dns_command_events_test.go),
[selection and connection tests](../../internal/pkg/eventanalysis/dns_selection_test.go),
[durable recovery tests](../../internal/pkg/hunter/dns_event_recovery_test.go)
and [operator upgrade instructions](../../cmd/hunt/README.md).

### Dedicated tap DNS configuration sources

Dedicated `tap dns` reads the documented environment for its capture ports,
domain and domain-file selectors, transport selection, tunneling, notices
and analysis-port agreement. Dotted environment aliases cannot supply those
values. An explicit flag takes precedence over the canonical environment, then
the selected YAML. Tests exercise the actual command preflight and verify that
the selected ports drive the capture predicate and both analysis paths.
[Tap DNS configuration tests](../../cmd/tap/dns_config_test.go).

### Dedicated tap HTTP, TLS and email configuration sources

Dedicated HTTP, TLS and email tap startup selects explicit flags, canonical
environment variables, selected YAML and defaults in that order.
Tests verify that HTTP and TLS capture use the ports selected for native
analysis, and that email selects ports from the active protocol. Explicit
`false` overrides enabled previews, and an explicit email preview size of
zero selects its documented default. The independently configured email log
preview applies when the dedicated body control is omitted.

Built tap commands reached their debug-listener preflight with malformed
dotted aliases present. The same malformed values in canonical variables
failed at their port or protocol field. The full affected package suites and
focused race tests passed.
[HTTP settings](../../cmd/tap/http_config_test.go),
[TLS settings](../../cmd/tap/tls_config_test.go),
[email settings](../../cmd/tap/email_config_test.go) and
[email log previews](../../cmd/tap/email_body_config_test.go).

### Command qualification by forwarding profile

| Command | Packet and selection evidence | Event evidence |
| --- | --- | --- |
| Generic hunt | [Live sticky relay](#generic-live-packet-capture-with-sticky-relay-failover) and [finite originals](#native-loopback-originals-through-finite-hunter-replay) | [Finite EOF, committed recovery and retirement](../../internal/pkg/hunter/offline_events_integration_test.go) |
| VoIP | [Live direct and relay originals with best-effort and reliable custody](../../cmd/hunt/live_tcp_originals_linux_test.go) | [Selected live TCP and finite VoIP output](../../cmd/hunt/live_voip_tcp_events_linux_test.go) and [file replay connection events](../../cmd/hunt/voip_negotiation_replay_test.go) |
| DNS | [Signed shared policy and sticky DNS routes](#dedicated-dns-with-shared-policy-and-sticky-failover) | [Selected TCP completion and both event profiles](#dns-replay-custody-at-the-processor) |
| HTTP | [Live sticky route with different processor policies](#dedicated-live-http-with-sticky-failover) | [File replay, tap parity and both event profiles](#http-replay-through-hunter-processor-and-native-tap) |
| TLS | [Exact selected ClientHello contributors](#tls-replay-custody-at-the-processor) | [Configured ports, completed ClientHello and both event profiles](#tls-replay-custody-at-the-processor) |
| Email | [Combined SMTP, POP3 and IMAP originals](#combined-mail-replay-through-the-packet-receiver) | [SMTP in both event profiles](#smtp-replay-custody-at-the-processor) |
| RADIUS | [Selected request and response with independent receiver association](#radius-replay-through-the-packet-receiver) | [Local group selection, configured ports and both event profiles](#native-radius-event-selection-and-reliable-recovery) |

The selected-original tests verify bytes and attribution together. DNS
tests cover coalesced ownership, independent IP selection and response
inheritance. HTTP, TLS and email test the complete filter-ID sets on captured
contributors and recheck selection at publication. Live RADIUS uses typed
response inheritance, and finite replay derives its local association from
the retained originals. The VoIP and SMS tests cover direct and inherited
filters and late dependent replies at the output boundary.
[DNS publication](../../internal/pkg/hunter/dns_native_path_test.go),
[HTTP publication](../../internal/pkg/hunter/http_selection_test.go),
[TLS publication](../../internal/pkg/hunter/tls_packet_selection_test.go),
[email publication](../../internal/pkg/hunter/mail_packet_selection_test.go),
[RADIUS response inheritance](../../internal/pkg/hunter/forwarding/radius_test.go)
and [SMS handoff tests](../../internal/pkg/hunter/voip_sms_group_selection_test.go).

The shared custody paths also have actual receiver tests for destination
blocking, sticky failover, restart and delivery after re-enablement. Dedicated
DNS and TLS tests verify native selection into the same reliable packet spool.
[Reliable packet destination tests](../../internal/pkg/hunter/packet_destination_failover_integration_test.go),
[reliable event destination tests](../../internal/pkg/hunter/event_destination_failover_integration_test.go),
[DNS native packet custody](../../internal/pkg/hunter/dns_reliable_path_test.go) and
[TLS native packet custody](../../internal/pkg/hunter/tls_reliable_path_test.go).

### Native tap and distributed command parity

HTTP and RADIUS compare both routes on the same captured originals. The
VoIP commands use the same fixture and expected negotiated packets and
connection summaries. The DNS, TLS and SMTP command tests verify selected
completion in both distributed forwarding and native tap. Both SMS paths
preserve finite file ownership when applying a multipart keyword selector.
[HTTP comparison](../../cmd/hunt/http_command_parity_test.go),
[RADIUS comparison](../../cmd/hunt/radius_command_replay_test.go),
[hunter VoIP](../../cmd/hunt/voip_negotiation_replay_test.go),
[native VoIP](../../cmd/tap/voip_negotiation_replay_test.go),
[DNS completion](../../cmd/tap/dns_events_integration_test.go),
[TLS completion](../../cmd/tap/tls_client_hello_events_integration_test.go),
[SMTP completion](../../cmd/tap/smtp_completion_events_integration_test.go)
and [native SMS](../../cmd/tap/sms_file_path_test.go).

The ECH tests cover hunter selection and processor retries. SSH and DNS
notices run through the hunter and the local log paths. Ordinary role builds
and LI exclusion qualify builds without the optional implementations. The
file replay comparisons use local capture files and loopback transport.
[ECH receiver](../../internal/pkg/processor/ech_transport_test.go),
[hunter SSH](../../internal/pkg/hunter/ssh_path_test.go),
[tap SSH](../../cmd/tap/ssh_path_test.go),
[hunter DNS notices](../../internal/pkg/hunter/dns_notice_path_test.go),
[tap DNS notices](../../cmd/tap/dns_notice_path_test.go) and
[role checks](../../scripts/check-build-matrix.sh).

### Fragmented TCP SIP originals in multi-file native tap replay

Ordinary VoIP tap can preserve the original Ethernet IPv4 and IPv6 fragments
of a TCP SIP message when the replay lists several inputs. Proof still binds
each contributor to the same input file and capture scope as the completed
message. Unified and per-call PCAP preserve the originals in capture order,
and the connection summary counts the physical packets and bytes.

The command tests cover an empty second file, two independent files with
reused tuples, fragment IDs and stream sequences, and a message split across
file boundaries. A coalesced original containing another message uses the
existing synthesized SIP output. Raw IP framing keeps its single-classic-PCAP
requirement. [Replay and file ownership tests](../../cmd/tap/fragmented_tcp_originals_test.go).

### Fragmented UDP connection accounting in live native tap

Ordinary live VoIP tap counts the verified originals of a directly selected
UDP datagram in its local `conn` stream, including when PCAP output is disabled.
It checks the source, capture handle, policy generation and completion before
using physical packet counts, IP and UDP payload bytes, and available capture
timing. The connection-only evidence stays local to analysis. A stale,
unfunded or invalid private proof leaves the logical datagram eligible for its
ordinary connection and packet handling. The stricter authority and custody
checks for PCAP originals still apply to PCAP output.

The isolated veth fixture checks IPv4 and IPv6 with connection logs alone and
with PCAP output. It verifies exact counts, byte totals, capture times and
selected originals. Deterministic tests check missing or retired evidence
and pressure in the reassembly, capture-input and forwarding pools.
[Live tap command tests](../../cmd/tap/voip_live_udp_fragment_events_linux_test.go),
[capture queue limits](../../internal/pkg/capture/packet_buffer_payload_test.go)
and [queued proof tests](../../internal/pkg/processor/source/live_fragment_policy_test.go).

### Canonical replay and native tap resource selection

Hunter file replay ignores undocumented dotted environment aliases for the
repeat count, pacing and live-only snaplen check. Canonical flags, environment
and selected YAML retain their precedence and the existing explicit false and
zero semantics. Dedicated tap capture and forwarding payload ceilings, packet
and SIP queue capacities, batch settings and SIP promotion controls use the
same canonical environment convention.
[Hunter replay source tests](../../cmd/hunt/offline_config_test.go),
[repeat and pacing tests](../../cmd/hunt/offline_repeat_test.go) and
[native tap resource tests](../../cmd/tap/resource_config_test.go).

Tap keeps the normalized kernel receive buffer size in the checked native
capture candidate and supplies it to each replacement interface. Zero and
negative settings select the existing default. Explicit live kernel settings
still conflict with file replay. The pipe-backed native reader test checks the
initial and replacement buffer requests after mutating the caller's original
value. [Tap file conflicts](../../cmd/tap/offline_config_test.go) and
[native activation and replacement](../../internal/pkg/processor/source/local_terminal_capture_test.go).

### Live fragment originals and disk overflow diagnostics

The effective report uses the same packet disk-overflow check as hunter
startup. Live best-effort VoIP permits disk overflow or fragment-original
preservation individually. Selecting both fails before reporting, capture or
storage startup. The report marks the incompatible alternative inactive
when only one is selected. Reliable and finite delivery keep their existing
disk-overflow checks. [Command diagnostics](../../cmd/show/config_test.go) and
[hunter startup validation](../../internal/pkg/hunter/offline_config.go).

### Configured limits and reservation release

The capture lane tests cover the exact regular and SIP shares, cancelled
admission, merger handoff, retirement and a concurrent close. The forwarding
tests cover the original and detached metadata through selected staging,
route retirement, blocked RPC, partial disk disposal, replay read failure and
cancelled send. The native source tests cover blocked and successful finite
handoffs. Temporary pressure and impossible records have different outcomes,
and the final release restores the original pool balance once.
[Capture lanes](../../internal/pkg/capture/packet_buffer_payload_test.go),
[forwarding ownership](../../internal/pkg/hunter/forwarding/payload_budget_test.go),
[disk replay](../../internal/pkg/hunter/forwarding/disk_source_budget_test.go),
[reliable replay](../../internal/pkg/hunter/packetforwarding/replay_credit_test.go)
and [native source](../../internal/pkg/processor/source/finite_payload_test.go).

Independent suites exercise limit pressure and subsequent admission across
capture domains, interfaces, bidirectional connections and worker-owned
framing. They cover IPv4 and IPv6 datagrams, fragments and bytes, SIP promotion
and detector entries, general and SIP TCP streams, application framing, and
mail sessions, bytes and contributors. The configured-limit and reservation
regressions passed twice under the race detector.
[IPv4 across scopes](../../internal/pkg/capture/defrag_test.go),
[IPv6 across interfaces](../../internal/pkg/capture/ipv6_budget_test.go),
[SIP promotion](../../internal/pkg/capture/sip_flow_classifier_test.go),
[detector scope](../../internal/pkg/detector/live_scope_test.go),
[general TCP](../../internal/pkg/eventanalysis/tcp_admission_test.go),
[SIP TCP](../../internal/pkg/voip/tcp_factory_limit_test.go),
[framing ownership](../../internal/pkg/eventanalysis/generic_retention_test.go)
and [mail reader ownership](../../internal/pkg/email/reader_resource_test.go).

Managed rules and signed policy envelopes have count or encoded-size limits.
Reliable event spools bound pending-loss metadata independently of logical
record retention. Operators can explicitly disable both byte and age limits.
In that configuration, pending disk records and their resident backlog can
continue to grow while the receiver is unavailable. Reopening durable custody
with lower limits preserves existing records and applies the configured
pressure policy to subsequent admission.
[Managed rules](../../internal/pkg/filtering/effective_policy.go),
[signed envelopes](../../internal/pkg/filterpolicy/signature.go),
[event loss metadata](../../internal/pkg/hunter/eventspool/durability_test.go),
[retained custody](../../internal/pkg/hunter/eventspool/spool_test.go) and
[event retention settings](../manual/src/appendices/config-reference.md).

### Dedicated TLS command input shapes

One replay capture exercises a complete ClientHello, every byte boundary
between two segments of the same record, identical and conflicting header
retransmissions, and a frame carrying both a selected and an unselected
ClientHello. It also includes a blocked SNI, a flow on a different port, an
invalid record version and an incomplete hello at EOF. The packet receiver
checks the exact originals and filter IDs. The memory-only and reliable event
receivers independently check flow IDs and completion timestamps. A second
capture exercises a valid large ClientHello below and above the configured
analysis allowance in packet and memory-only event delivery. A later short
ClientHello succeeds in both cases. The command tests passed twice under the
race detector.
[TLS command test](../../cmd/hunt/tls_command_events_test.go).

### Capture and forwarding allocation preflight

Hunter and native tap prepare their regular, SIP and output channel storage
before opening durable stores. The hunter prepares its first packet staging
array when the selected delivery mode can forward packets. The capture
manager consumes the prepared lanes once and starts its merger at the source
activation boundary. Tap similarly prepares its staging and outgoing batch
queue before opening the managed filter store. Fresh forwarding managers and
replacement capture generations keep their existing independent ownership.

Counts that fit integer arithmetic can still exceed the Go runtime's single
allocation range. The checked constructors report the relevant setting when
the allocation fails in that range. The tests verify finite and reliable
hunter preflight, live and file tap preflight, one-time resource transfer,
and native reader replacement. [Hunter constructor](../../internal/pkg/hunter/resources_test.go),
[capture lane transfer](../../internal/pkg/capture/packet_buffer_priority_test.go),
[forwarding staging](../../internal/pkg/hunter/forwarding/resources_test.go),
[tap command](../../cmd/tap/resource_config_test.go) and
[native source](../../internal/pkg/processor/source/local_resources_test.go).

### Dedicated VoIP TCP command input shapes

The packet and event commands replay the same Ethernet capture over mTLS.
One selected INVITE is split inside the method, From user, Content-Length,
header terminator and SDP body. A second selected INVITE fits in one original.
The capture also includes an identical tail retransmission, an unselected
message, conflicting lengths, and an incomplete body at EOF. The packet
receiver checks exact selected originals and SIP filter attribution. The event
receiver checks physical times, counts and bytes in the selected connection
summary, excluding Ethernet padding from IP bytes. A second capture checks
default and constrained SIP retention using an ordinary INVITE followed by a
52 KiB selected message. Both modes preserve the first result and report the
finite replay error when the larger message exceeds the configured allowance.
Both command modes passed twice under the race detector.
[VoIP command tests](../../cmd/hunt/voip_tcp_replay_shapes_test.go).

### Dedicated HTTP command input shapes

The packet, memory-only event, reliable event and native tap commands share
one input file. It includes a complete request, every byte boundary in a
two-segment request with Host and Content-Length fields, an identical
retransmission, a mixed coalesced frame, physical capture truncation, a header
over the configured limit, and conflicting length and transfer framing. Each
split case ends both TCP directions to release its framing workspace before
the next connection. The receivers verify exact PCAP originals and filter
attribution, request completion timestamps and response association. All four
profiles passed twice under the race detector.
[HTTP command test](../../cmd/hunt/http_command_parity_test.go).

For native tap replay, a later observation at the existing HTTP idle boundary
joins expired parser workers and settles already resolved packet output before
the processor observes later native request metadata. The replay regression
checks a request and response followed by a capture-time gap and a closed
transaction followed by intermediate observations across the same elapsed
time. Both produce one joined log row with the request completion time and
HTTP status.
The delayed-reader test exercises the inclusive deadline and verifies that the
expired worker releases its reservations after publication.
[Tap replay regression](../../cmd/hunt/http_command_parity_test.go) and
[native reader retirement](../../internal/pkg/http/hunter_retention_clock_test.go).

### Shared SSH, DNS notice and SMS verification

Generic packet forwarding supplies SSH originals to the processor's analyzer.
Event forwarding exercises the same directional handshake framing at the
hunter. The split, overlap, role and quota tests exercise those shared parser
boundaries. The mTLS receiver and native tap tests verify the resulting
handshake events and log output. [SSH framing](../../internal/pkg/ssh/handshake_test.go),
[SSH reassembly](../../internal/pkg/eventanalysis/ssh_reassembly_test.go),
[hunter to processor](../../internal/pkg/hunter/ssh_path_test.go) and
[native tap](../../cmd/tap/ssh_path_test.go).

DNS notices use the same completed-query admission as DNS events. The tested
cases include retransmission, scoped correlation, analyzer generation and a
receiver that declines the event kind. Packet forwarding also exercises the
processor's independent notice ownership. [DNS selection](../../internal/pkg/eventanalysis/dns_selection_test.go),
[hunter notices](../../internal/pkg/hunter/dns_notice_path_test.go) and
[processor notices](../../internal/pkg/processor/dns_notice_integration_test.go).

Multipart SMS tests exercise exact originals, ambiguous and conflicting parts,
resource refusal, expiry and application of the current selection. The command
cases verify file and VLAN separation and the event receiver's acceptance of
replies only within the group's original deadline.
[Selected packet originals](../../cmd/hunt/sms_file_path_test.go),
[event receiver](../../cmd/hunt/sms_event_lifetime_test.go) and
[multipart ownership](../../internal/pkg/hunter/voip_sms_group_selection_test.go).
