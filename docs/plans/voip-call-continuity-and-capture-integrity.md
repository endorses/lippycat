# VoIP call continuity and capture integrity

**Status** Implemented and verified.

Keep SIP transaction and dialog state distinct from the lifetime of a tracked
call. A call with a pending attempt or an established dialog should retain its
authorized media and output ownership. A completed call should release its
resources once, and independently authorized SIP should remain eligible for
signaling output. Correct ESP context accounting and clarify how operators can
verify live capture and interpret drop counters.

## SIP transactions, dialogs, and call completion

- [x] Define shared transition rules for INVITE transactions, established
  dialogs, and call completion. Use the existing parsed SIP metadata, retry
  policy, and scoped call identity. Treat a CANCEL response as the result of
  the cancellation transaction. Use a matched final INVITE response to resolve
  its INVITE attempt, and a matched BYE to end its dialog. Keep other pending
  attempts and confirmed dialogs active. [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html#section-9)
- [x] Keep transaction matching, cross-hop deduplication, and dialog identity
  distinct. Reuse an attempt slot for repeated observations only when the
  available evidence identifies the same attempt. Preserve the existing
  retention limits and source isolation. Keep ambiguous and legacy metadata
  conservative, especially when it would extend authorization or change the
  state of an established dialog.
- [x] Make branch exhaustion eligible for a bounded continuation window on the
  existing observation clock. Reuse the configured grace period for an
  otherwise cancelled unanswered call and preserve the existing retry window for
  eligible INVITE failures. A verified continuation within its window keeps
  the current lifetime and invalidates the pending close. Duplicate and
  unrelated observations leave the deadline fixed. A last-dialog hangup still
  uses the existing trailing-media grace.
- [x] Use these rules in native UDP and TCP VoIP processing, the call
  aggregator and completion monitor, and the media-policy path that uses
  `callselection.Tracker`. Keep the TUI state consistent with accepted
  attempts and dialogs. Fence every deferred close by the scoped call lifetime
  and its current transition version so a stale callback cannot retire a call
  that is still active.
- [x] Keep endpoint ownership, per-call PCAP, and the media admission bridge
  attached to the accepted call lifetime. Evaluate each continuation and its
  SDP against the active selectors before updating media ownership. Release
  resources once, and run completion hooks only on the completion paths that
  own them. Preserve separate shutdown semantics, task expiry, replay guards,
  failure policies, and the existing rules for starting a fresh generation
  after finalization.

Start with the [native SIP processor](../../internal/pkg/voip/processor/sip_detector.go),
[TCP SIP handling](../../internal/pkg/voip/tcp_handler_tap.go),
[call aggregator](../../internal/pkg/voip/call_aggregator.go),
[completion monitor](../../internal/pkg/processor/call_completion_monitor.go),
[call lifecycle registry](../../internal/pkg/processor/call_lifecycle.go),
[call selection tracker](../../internal/pkg/callselection/tracker.go), and
[admission bridge](../../internal/pkg/voip/admission/bridge.go).

## Authorized signaling output

- [x] Distinguish a SIP packet that passes source policy and LI admission from
  a packet that may update call state or write to the per-call PCAP. Preserve
  strict parsing, packet provenance, current task admission, signed policy
  checks, deduplication, and delivery ordering. Require independently verified
  current authorization on the signaling path after the call lifecycle ends.
- [x] Keep that signaling decision limited to X2. X3 and per-call PCAP still
  require their own valid call lifetime and media or writer admission. Preserve
  source-level signaling policy and the effective SIP selector across CLI,
  environment, and YAML configuration. Confirm the behavior in local capture
  and the shared processor pipeline with existing wire and PDU formats.

The [source VoIP policy](../../internal/pkg/processor/source/voip_policy.go),
[processor packet pipeline](../../internal/pkg/processor/processor_packet_pipeline.go),
and [LI packet handling](../../internal/pkg/processor/processor_li_packet.go)
are the entry points for this work.

## ESP context budget

- [x] Give the existing TTL cache a deletion operation that owns both the map
  change and its reservation release under the cache lock. Release exactly
  one slot for an occupied key, and leave the budget unchanged for an absent
  key. Use the operation for context invalidation in the capture path so
  replacement, expiry, and teardown use consistent accounting.
- [x] Preserve the shared capacity, namespace isolation, TTL, and refusal
  behavior at actual exhaustion. Test deletion, reinsertion, repeated deletion,
  and cleanup across caches sharing the budget. Assert that an invalidated
  context is unavailable and that capacity released by cleanup can be reused.

Use the [TTL cache](../../internal/pkg/capture/ttlcache.go),
[capture context handling](../../internal/pkg/capture/capture.go), and the
[existing budget tests](../../internal/pkg/capture/esp_context_budget_test.go).
This work can land independently of the call-lifecycle changes.

## Capture diagnostics and upgrade verification

- [x] Document the distinction between the JSON `Capture heartbeat` and the
  gRPC hunter heartbeat. Define the scope and units of `pcap_kernel_dropped`,
  `pcap_interface_dropped`, `total_kernel_dropped`, `packet_buffer_dropped`, and
  gRPC `stats.packets_dropped`. Explain how to calculate deltas within a capture
  lifetime and how to avoid summing repeated aggregates across interfaces.
- [x] Document how to identify the active live capture backend and verify the
  configured and effective receive buffer when the backend exposes it. Explain
  the distinction between socket receive-buffer accounting and a libpcap packet
  ring. Preserve exact kernel enforcement of the effective capture predicate.
- [x] Compare the capture backends using the same synthetic workload and
  supported interface types. Record backend, buffer settings, packet rates,
  and separate kernel and userspace drop deltas as observations.
- [x] Check the tap upgrade instructions for managed filter-store migration,
  configuration precedence, and LI startup synchronization. Keep output-format
  compatibility explicit and use generated data for compatibility checks.

Start with [capture telemetry](../../internal/pkg/capture/telemetry.go),
[hunter management statistics](../../api/proto/management.proto), the
[performance guide](../PERFORMANCE.md), and the [tap guide](../../cmd/tap/README.md).

## Regression coverage and delivery

- [x] Add deterministic transition tests for a single cancelled attempt,
  parallel attempts, serial continuation, multiple confirmed dialogs, and a
  failed in-dialog re-INVITE. Check ordinary closure, expiry, late and duplicate
  observations, clock boundaries, and generation isolation. Use synthetic
  metadata and the existing manual-clock helpers.
- [x] Verify with generated traffic that accepted continuations keep the
  correct TUI state, per-call PCAP, and task-authorized X2 and X3 output.
  Verify that finalized or revoked media lifetimes cannot resume through the
  signaling path. Cover local and processor-managed media policy, live and
  offline capture, and selector settings enabled and disabled.
- [x] Exercise the media admission bridge with bounded lifecycle test fixtures.
  Verify that ordinary call continuity retains the correct owner and that
  actual loss of valid ownership still applies the configured failure policy
  and explicit capture restrictions.
- [x] Run the focused packages with race detection and the `all` and `all li`
  tags, then run `make test` and the affected build partitions. Use the existing
  Linux capture and eBPF checks in an environment that can run them. If manual
  content changes, update every configured translation and run `make manual-check`
  and `make manual`.
- [x] Use generated fixtures and bounded diagnostic counters throughout. Track
  verified completion here and commit the implementation and checklist updates.

## SIP signaling and multi-hop follow-up

- [x] Preserve early-dialog UPDATE signaling and SDP, ACKs linked to failed
  INVITEs, and repeated BYE observations with exact branch matching for the
  corresponding responses. Keep the existing output admission rules and
  completion deadlines.
- [x] Bound INVITE history by sequence and branch. Keep each branch outcome
  independent and let resolved re-INVITE history make room for newer CSeq
  values in the same dialog. An unanswered observation of an INVITE sequence
  that already established a dialog should not stall last-BYE completion
  without evidence of another pending dialog.
- [x] Document the continuation behavior for `408`, `480`, and `486` when the
  failed branch exhausts all observed attempts.
- [x] Verify the SIP changes in shared transition tests, the native processor,
  and task-authorized signaling and per-call PCAP output.
- [x] Preserve RTP eBPF enforcement when bounded, ordered Via evidence links
  adjacent proxy hops observing the same INVITE and unchanged SDP. Match final
  responses to their exact observed branches. Check linked RTP admission in a
  live tap and exercise fallback for missing evidence, sibling forks, and
  changed SDP.

Distinct signaling addresses and identical SDP can still represent separate
forks. The admission bridge requires adjacent Via chains within the selected
call lifetime. Matching only a shared upstream suffix or observing a different
SDP body leaves the configured fallback in effect.
[Tap admission behavior](../../cmd/tap/README.md#opt-in-voip-ebpf-media-admission)

## INVITE retries, provisional hops, and final BYE handling

- [x] Keep eligible challenges and diversions in the selected call lifetime
  for the configured SIP retry window or PCAP grace. Require a higher CSeq
  for `401`, `407`, and `422`, retain exact branch evidence, and recheck current
  selection before continuing.
- [x] Retain enforcing RTP admission for linked observations through ordinary
  ringing, consistent provisional SDP, and a verified canceled path that
  forwards. Apply the configured fallback when complete Via or media evidence
  is unavailable.
- [x] Retain a matched BYE challenge and its exact retry through the original
  trailing-media grace, while completing the dialog once.
- [x] Bound cleanup when a distinct early fork remains pending after the last
  BYE. Accept an exact answer inside the original grace and fence the pending
  close by the current call lifetime and transition.

## Diversion timing and terminal signaling

- [x] Keep selected route advances after `500` and `504`, and higher-CSeq
  renegotiation after `415`, `420`, `421`, `484`, and `488`, in the same call.
- [x] Read and document an independent SIP diversion window for tap and
  processor capture with per-call grace as the default. Verify that diversion
  timing leaves the final BYE deadline unchanged.
- [x] Deliver independently authorized SIP from rejected same-CSeq retries
  after `401`, `407`, and `422` through the original retry deadline. Preserve
  the existing call state and ownership.
- [x] Retain exact negative ACKs for terminal INVITE failures in per-call PCAP
  during existing grace. Release media immediately and verify that unrelated
  signaling and RTP cannot reopen the call or enter its PCAP.
