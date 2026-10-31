# SMTP shared original ownership implementation plan

Date: 2026-10-31

Status: In progress; native shared-original forwarding verified for best-effort and reliable paths; retained retransmissions verified; remaining failure and LI qualification open

Branch: `main`

Parent plan: [Hunter completeness implementation](hunter-completeness-implementation.md)

## Scope and delivery boundary

Support one captured SMTP packet whose application bytes belong to multiple
transactions without slicing, synthesizing or duplicating that original. Keep
the existing one-owner path and its capture-time selection lifetimes. The current
fail-closed treatment of indivisible transaction crossings remains authoritative
until the shared path and its failure transitions are verified.

A process-local grouped selection evaluator is a prerequisite. Adding that
evaluator to the existing one-owner path does not implement shared ownership,
native classification, delayed release or multi-transaction forwarding.

This work uses existing packet, metadata, policy and spool formats. It introduces
no wire or storage change. Any later proposal to serialize coverage, grouped
proofs, transaction IDs or multiple email metadata records requires a separate
compatibility review before implementation, including producer/consumer changes,
negotiation, retained-data recovery and downgrade behavior. Local lifetime tokens
must never become signed authority or a recoverable wire claim.

Configured resource limits, expiry, authorization and custody remain correctness
requirements. No throughput, latency, RSS, soak or restart-performance gate is
introduced. Implementation tasks remain unchecked until supported by recorded
evidence.

## Grouped-evaluator prerequisite

The initial one-owner SMTP path supplied an owner group and separate packet-local
IP evidence to a process-local evaluator. Native graph integration and production
qualification were added in later increments recorded below. The checked tasks
identify verified behavior; unchecked tasks retain the remaining scope.

- [x] Evaluate OR alternatives within each owner and AND across owners under one application-policy read lock; preserve independent packet-local IP selection.
- [x] Recheck grouped selection at producer acceptance and sealing. Empty owner groups deny semantic selection; empty-policy allow requires its captured uninterrupted lifetime.
- [x] Restrict flat inherited IDs to current predicates present in every owner; keep packet-local direct attribution separate. Different owner-specific alternatives must not become a union of per-consumer claims.
- [x] Use flow-only SMTP metadata when the helper has no semantic owner or multiple owners, without mutating caller metadata or original capture bytes.
- [x] Construct bounded grouped provider proofs from captured packet/common snapshots, enforce every local owner selector, and preflight descriptor/text budgets without allocation.
- [x] Retain live SMTP provider proof reservations through producer acceptance and sealing; release on rejection, sealing, terminal discard or close, including EOF parser drain.
- [x] Implement the internal bounded original/owner graph core with non-destructive completion, full-range coverage, ordered leases and native-closure pins; verify it independently before activating native shared originals.

## Ownership and API responsibilities

The email package owns raw originals, native byte ranges, transaction lifecycle,
local content selection and resource reservations. The hunter package owns
ordinary remote predicate evidence, grouped evaluation, final attribution and
publication through the existing producer. Parser callbacks report completed
facts; they cannot detach arbitrary originals or grant authority by metadata.

| Owner                     | Proposed responsibility                                                                                        | Existing integration points                                               |
| ------------------------- | -------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| Native SMTP observer      | Establish transaction identities, command/reply association and classified stream ranges before reader handoff | `internal/pkg/email/smtp_session.go`, `tcp_stream.go`                     |
| Hunter mail generation    | Map native stream offsets to original TCP payload intervals within one scoped generation                       | `internal/pkg/email/email_packet_processor.go`, `mail_boundary_hunter.go` |
| Mail buffer store         | Own the bounded original/owner graph, verdicts, references and atomic release decisions                        | `internal/pkg/email/tcp_buffer.go`, `hunter_buffer_config.go`             |
| Email handler             | Apply local content selection and report immutable owner completion or rejection                               | `internal/pkg/email/tcp_handler_hunter.go`, `mail_selection.go`           |
| Hunter selection provider | Freeze predicate lifetimes, construct bounded grouped evidence and revalidate it                               | `internal/pkg/hunter/mail_selection.go`, `mail_forwarding.go`             |
| Packet producer           | Recheck local evidence and capture authority at acceptance and sealing; preserve existing custody behavior     | `internal/pkg/hunter/forwarding/manager.go`                               |

### Establish the internal contracts

- [x] Define generation-local transaction and original-observation identities. Use existing source/epoch/scope facts; tuple text, a display session ID or TCP sequence alone cannot identify an owner. Handle identity exhaustion explicitly.
- [ ] Define half-open directional stream ranges with checked offsets and explicit classification state. Preserve sequence-wrap handling without comparing unrelated generations or treating arbitrarily old sequences as current.
- [x] Replace completion-driven detachment with internal operations for registering an original, assigning classified ranges, resolving an owner and acquiring only publication-ready originals. Name the operations by responsibility and document lock/ownership contracts.
- [x] Add store-owned reference types and internal `RegisterOriginal`, `AssignRanges`, `ResolveOwner` and `AcquireReady` boundaries, or equivalent responsibility-based names. Keep existing `Buffer`/lease callers working through adapters while integration proceeds; callbacks carry references and immutable facts instead of mutable graph records.
- [x] Keep one store record for each original observation and immutable capture-time snapshot. Owner edges reference that record; they do not copy raw payload or create a second original count.
- [ ] Represent owner state explicitly: pending, completed match, completed nonmatch, abandoned, unavailable or failed. Native closure, parser completion and successful SMTP delivery are distinct facts.
- [ ] Preserve existing one-owner behavior through the same contracts rather than maintaining a second selection implementation.

## Native classification and complete coverage

Message-derived eligibility requires complete coverage of an original's application payload.
Ethernet/IP/TCP headers remain original provenance; they do not manufacture a
message owner. A selected owner cannot absorb an unclassified prefix, suffix,
other transaction, authentication exchange or encrypted payload.

- [x] Register raw ownership before native reconstruction can trigger an asynchronous parser callback. Publish range classifications from `smtpSession.observe` before handing the corresponding bytes to directional readers.
- [x] Associate MAIL, RCPT, DATA, accepted DATA content and authorizing replies with stable originating transactions. Preserve captured command/reply order, multiline replies and first-byte association even when parser workers lag.
- [x] Keep the final reply to DATA_END associated with its originating transaction. A later MAIL or 354 cannot acquire that earlier reply merely because it remains queued.
- [x] Classify nontransaction commands, greetings and other control ranges explicitly. Define which, if any, have independent publication authority; do not assign them to the nearest selected transaction by default.
- [x] Mark an original's coverage sealed only when its entire payload interval is classified. Completion of one owner is insufficient if the same original contains an unresolved later command or transaction.
- [x] Preserve original bytes, link format, timestamps, lengths and scope on publication. Never trim a shared packet into a synthetic capture or publish it once for each owner.
- [x] Resolve overlapping retransmissions through existing integrity checks before assigning ranges. Identical retransmissions must map to the correct original transaction; conflicting bytes invalidate affected interpretation.
- [x] Define late-retransmission handling after owner completion and retirement. Retain only bounded terminal summaries or sequence frontiers with bounded holes; when historical ownership is unavailable, reject semantic inheritance explicitly instead of attaching the packet to a new transaction.
- [x] Keep any independent whole-packet selection available according to its original capture-time evidence. It cannot turn unavailable message fields into a positive content match.

## Selection algebra and attribution

For ordinary remote selection, a shared original may qualify through an
independent whole-packet IP predicate, or through every relevant owner having a
surviving selecting predicate. Within one owner's original evidence, predicates
are OR alternatives; across owners, their requirements are conjunctive. An
explicit empty-policy allow is its own uninterrupted lifetime, not an empty group
that becomes true accidentally. Local selectors remain a separate conjunction.

Conceptually, publication requires:

```text
current capture authority
AND current local selection for every applicable owner
AND (surviving whole-packet IP proof
     OR (surviving owner-1 alternatives AND ... AND owner-N alternatives))
```

Unknown or unresolved coverage does not satisfy the owner branch. Independent
packet selection bypasses remote message predicates only; it does not bypass a
configured local positive selector or an applicable capture/LI restriction.

- [x] Specify bounded immutable grouped evidence in the hunter selection provider. Keep packet-local IP evidence separate from message-derived groups and keep local lifetime guards explicit.
- [x] Intersect capture-time candidate lifetimes across all contributors to each completed message before constructing that owner's alternatives. New rules cannot select earlier message bytes.
- [x] Evaluate each owner group independently against current lifetimes. Revocation may remove alternatives within a group; it cannot be hidden by a surviving predicate belonging only to another owner.
- [ ] Preserve equivalent renewals, permanently reject removed/re-added lifetimes for old bytes, and cover allow-deny-allow transitions without reviving empty-policy evidence.
- [x] Revalidate the complete conjunction at producer acceptance and sealing. Do not replace it with `CurrentSelection` over a flat union, whose semantics are OR.
- [x] Define attribution separately from eligibility. Return only claims the existing output schema can express truthfully, distinguishing independent packet IP selection from inherited message evidence.
- [ ] Keep LI task delivery fail-closed for shared originals unless the emitted task/filter claim independently authorizes the whole packet. Joint coverage by rule A on one transaction and rule B on another must not send both transactions to each individual task through flat union IDs.
- [ ] Preserve signed capture generation, lease expiry, destination permission and authenticated authority checks independently of ordinary grouped evidence. Keep signed/event/learned/media boundaries strict as required by their existing owners.
- [ ] Continue opting into ordinary policy continuity only for processors that preserve these contribution lifetimes. Helpers, wrappers and routers cannot acquire that capability accidentally.

## Deferred release, metadata and retirement

- [x] Hold a shared original until the coverage and verdicts required by its chosen selection branch are complete. The message-derived branch waits for every relevant owner; independent whole-packet selection still satisfies all applicable local positive selectors. Detach atomically at most once; completion callbacks cannot race a second detachment.
- [x] Preserve future originals and unresolved owners when an earlier owner completes. Avoid holding the store mutex while matching mutable policy or calling a forwarder.
- [x] Emit singular email metadata only when it describes the original truthfully. For a multi-transaction original use flow-only SMTP metadata with the existing schema; never copy one owner's sender, subject or body onto other owners' bytes.
- [x] Preserve batch detachment-to-custody order across concurrent flushes while final selection reservations release outside the batching mutex; prove that blocked earlier proof release cannot let later sink or memory-queue admission overtake it.
- [ ] Allow unrelated, fully resolved originals to progress without silently bypassing any established TCP predecessor requirement. Define how queued shared originals affect ordering.
- [x] Resolve RSET, replacement MAIL, rejected DATA and QUIT against their exact owner ranges. Abandoning one transaction must neither erase future originals nor grant authority over its abandoned bytes.
- [x] Handle STARTTLS at the accepted directional cutoffs. Encrypted tails require explicit classification and cannot inherit plaintext email selection; a shared plaintext/encrypted original remains indivisible.
- [ ] On EOF, gap, corruption, parser failure, expiry or shutdown, resolve remaining ownership explicitly. Incomplete content cannot become a completed match, and EOF does not invent future timestamps or SMTP success.
- [x] Retain bounded resolved summaries while later captured replies or already-owned originals still reference them. Retire a summary only after its classification obligations, original references and detached publication guards are settled.
- [ ] Keep transport reconnect independent of the graph's capture lifetime. Fence or retire graph state on actual capture epoch, pass or authoritative policy boundaries according to existing lifecycle rules.

## Resource reservations and accounting

- [x] Reserve pending raw spans, packet slots and provider snapshot allocation before construction; keep admission charges through provider return after termination, and bound concurrent content/session/aggregate use. Use allocation-free exact snapshot budgets for the hunter and its local wrapper.
- [x] Expose quota-bounded graph gauges for pending shared originals, retained originals/owners/links/ranges and detached leases in the existing buffer snapshot, including closed graphs held by publication.
- [x] Reserve complete packet/selection queue backing capacity before allocation, including simultaneous old/new arrays during growth and legacy split. Retain graph-prefix backing until the final alias is detached; transfer exact detached legacy arrays and lease descriptors through external release.
- [x] Preflight mail scope-key text from its retained encoding without allocating decoded encapsulation layers; preserve exact key admission at the configured metadata boundary.
- [x] Reserve legacy common evidence before the first and every replacement intersection, keep old/new results charged together, validate each offered bound and transfer final evidence to lease selection custody without duplicating charges.
- [x] Expose fixed first-session-abort reason counters with store lifetime and session units; preserve the first cause, group unknown text without retaining labels and saturate counts with a sticky marker.
- [x] Reserve fixed session descriptors and retained identity text before admission against session/aggregate byte envelopes; use an intrusive registered-session list, retain charges through final owner release and expose the session subportion separately from parser/proof content.
- [x] Reserve per-original identity descriptors and interface/path/scope text before provider callbacks and cloning; carry original charges through discard and both lease paths without dropping reservations during construction.
- [x] Reserve and independently clone provenance descriptors/path and packet/original/effective ancillary arrays; charge every recognized immutable capture stamp and preserve metadata ownership through both lease paths.
- [x] Reserve retained abort callback text before cloning under existing content/session/aggregate limits, use static recognized reasons at exhaustion and retain dynamic text through notification completion and final session retirement.
- [x] Preserve exact raw and ancillary slice capacity while cloning retained originals; verify mutation isolation without relying on append growth headroom.
- [ ] Charge original records, range descriptors, owner records, owner-original links, terminal summaries, grouped proofs and retained metadata before allocation. Reuse existing session/producer envelopes and document each scope; add a setting only if an existing envelope cannot express the required bound.
- [x] Keep original payload charged once even when several owners reference it. Share immutable owner summaries by reference and retain their reservations while queued callbacks or leases can still use them.
- [x] Bound owner/link growth independently of packet count: one packet can contain many SMTP commands. Check multiplication, offset and counter overflow before mutation.
- [x] Qualify detached native grouped-proof reservation refusal against configured content, session-byte and aggregate-byte envelopes; refuse before selection construction, count detached and queued originals once, release all reservations and preserve an independent healthy scope.
- [ ] Define deterministic refusal on exhaustion that preserves admitted ownership and prevents partial publication. Resource pressure cannot resolve unknown coverage as selected.
- [ ] Release every reservation exactly once through match, nonmatch, reset, parser fault, rejected handoff, cancellation, EOF and shutdown. Preserve detached lease accounting until external use stops.
- [ ] Count each original's final outcome once. Multiple rejecting owners do not create multiple packet drops; intentional nonmatch/abandonment remains separate from integrity/resource/incomplete-analysis loss and transport-owned failures.
- [x] Expose pending shared originals, owner/link usage and terminal reasons through existing safe diagnostics or explicitly scoped additions. Do not disclose email content in default logs.

## Production integration and verification

Tests must exercise the actual email processor, native observer, handler,
capability finalizer, hunter policy coordinator and packet producer. A grouped
evaluator unit test or a manually constructed owner ledger is insufficient to
claim shared-original support.

- [x] Verify ordinary one-owner traces first, including legacy non-provider consumers and unsupported capability rejection. Keep unrelated analyzer paths on their existing strict policy boundary.
- [x] Feed a captured original spanning two and then three transactions through native SMTP reconstruction. Verify that every emitted byte belongs to the original and that it is published only once.
- [x] Cover all owners matching the same predicate, different OR alternatives per owner, one nonmatch, one unresolved owner and independent whole-packet IP selection. Assert local-filter conjunction in every branch.
- [x] Hold the native generation publication mutex before the first owner resolves, capture all originals of three transactions through the real native parser/store path, and verify sealed coverage, retained reservations and ordered single publication after release. This uses a bounded fixture provider; actual Hunter producer coverage remains separate.
- [ ] Block the first completion while later transactions arrive. Verify sealed coverage, deferred publication, bounded reservations and preservation of future originals under callback scheduling changes.
- [x] Revoke one owner's only predicate after another owner completes, add a new matching rule, remove/re-add a prior rule, and revoke between producer acceptance and sealing. Assert no authority revival and correct surviving attribution.
- [x] Preserve the envelope and cumulative pending budget across rejected DATA retries, including added recipients and address/subject selection through native originals. Verify RSET/replacement, rejected DATA/replacement and failed STARTTLS control originals cannot borrow later message content.
- [x] Distinguish parser resource/read failures from clean EOF even when native FIN arrives before parser completion; require scheduling-independent terminal outcomes.
- [x] Stop plaintext message interpretation after QUIT, including coalesced or later forged transaction commands.
- [ ] Exercise coalesced abandoned/replacement MAIL, previous acceptance/current replies, multiline replies, DATA rejection, resets, EOF, QUIT and STARTTLS plaintext/encrypted tails. Verify explicit outcomes for every original.
- [ ] Cover TCP sequence wrap, identical/conflicting overlap, late retransmission after completion and after bounded history retirement, scoped tuple reuse and actual capture epoch replacement.
- [x] Run real best-effort packet and reliable local-spool paths with the protocol email catalog and the real startup finalizer. Verify original source facts, truthful metadata, attribution, exact retained records and no duplicate custody from multiple owner completions.
- [x] Verify actual native two/three-owner output IDs against real LI manager task lookup with explicit synthetic task mappings: disjoint owner predicates grant no shared-original task claim, a common predicate grants only its own claim, and singular originals preserve truthful owner claims. SMTP task activation/encoding remains unsupported; this does not qualify signed capture authority.
- [ ] Verify LI handling with distinct owner rules/tasks so flat IDs cannot expose unrelated bytes; preserve ordinary-versus-signed authority separation and signed expiry/generation checks.
- [ ] Exhaust each reservation class, cancel blocked publication and shut down with pending owners/leases. Check all releases and packet outcomes, including race checks for changed concurrent ownership.
- [ ] Run affected shared-consumer regressions for SMTP event parsing and applicable local tap paths. Record unsupported combinations explicitly rather than claiming parity from helper presence.
- [ ] Run focused package and relevant build checks. Ask before tests requiring execution outside the sandbox or live capture privileges; record unavailable checks as not run.
- [x] Update command documentation and affected manual translations when behavior becomes available; run `make manual-check` and `make manual` if manual content changes.
- [ ] Format files before staging. Commit each verified implementation increment with corresponding checked plan tasks and concrete evidence; keep unresolved shared-original tasks open.

## Evidence log

These entries record successive implementation increments. Early prerequisite
limitations are superseded by the later native integration and qualification
entries; unchecked tasks above remain the current outstanding scope.

The required `make GOFLAGS=-p=2 test build-matrix verify-no-li` run passes the
all-tag and LI suites, binary/package partitions, vetting and non-LI exclusion.
Focused producer/selection checks and full hunter/email/forwarding race suites
also pass after review. No manual content or wire/storage format changes were
made. CUDA link/device, live capture and native Windows checks are not claimed.

| Task                                            | Implementation                                                                                                                      | Checks and observed result                                                                                                                                                                                                                                       | Remaining limitation                                                                                                                                                 |
| ----------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Grouped selection and truthful flat attribution | [Packet selection evaluator](../../internal/pkg/hunter/mail_packet_selection.go), existing one-owner provider and producer callback | Producer admission/sealing tests pass for disjoint alternatives, common IDs, nonmatches, withdrawal/re-addition, independent IP, local guard, empty-policy lifetimes, atomic policy evaluation and flow-only metadata. Hunter/email/forwarding race checks pass. | Native shared-original classification, graph retention, metadata/proof reservations and end-to-end qualification remain open; crossing originals are still rejected. |

### Native classification prerequisite

Native observer integration is now verified for transaction, control, unavailable
and encrypted ranges, including first-byte reply binding and final DATA replies
after decision retirement. Stable transaction IDs are scoped client offsets.
The original raw store precedes native callbacks and the observer publishes range
classifications before reader handoff. Immutable range views and ledger capacity
have checked scoped metadata reservations; EOF parser workers and blocked
publication retain their pins until release.

Actual hunter producer tests qualify separate controls under captured IP and
explicit empty-policy evidence, local positive-selector refusal, truthful flow-only
metadata, original capture facts, capture order for the exercised traces and late
EOF FIN/unknown-line drain. Email-only traces exclude separate controls; indivisible
mixed originals still abort. The affected email/hunter/connection/filtering/
forwarding/analyzer/processor race suite passes. The manual and ca/de translations
now describe these bounded semantics.

These checks do not qualify shared multi-transaction originals. The store still
uses completion leases rather than a retained original/owner graph, and the
native provider still supplies one owner. Non-destructive resolution, multi-owner
proof retention, complete coverage sealing, retransmission history and aggregate
physical accounting remain unchecked above. The earlier evidence-table limitation
about missing native classification and scoped metadata reservations is superseded
by this prerequisite only; the remaining graph and qualification limitations stand.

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

### Retained graph core and producer proof custody

The optional grouped provider now constructs per-owner alternatives directly from
captured packet and common-message snapshots. It validates every applicable local
selector and captured local lifetime, preserves independent packet evidence, and
uses the existing atomic grouped evaluator at admission and sealing. Actual
provider-to-producer tests cover disjoint alternatives, truthful flat-ID
intersection, withdrawal/re-addition, empty-policy lifetimes, foreign scopes,
local guards and finite proof budgets. This is provider qualification, not native
multi-transaction qualification.

The live one-owner handler now reserves its proof budget before construction.
Allocation-free preflight uses a checked upper bound from captured candidate
counts and ID lengths, including temporary owner-adapter descriptors. Unused
space is released after construction. Reserving all remaining session headroom
was rejected during testing because concurrent raw admission could encounter
artificial exhaustion. The final implementation reserves only the bounded proof
budget and retains its actual logical charge until the producer's final check.

`PacketEnvelope.ReleaseCaptureSelection` is process-local. Producer admission
transfers release responsibility even on rejection. Sealing clears the callback
and releases reservations before external batch custody; close discards pending
callbacks and fences late admission. Releases run outside the batching lock and
must not reenter capture-policy mutation. Adapter tests verify neither callbacks
nor release hooks cross transport. Detached EOF publication can reserve while a
worker/lease still owns the session; queued proofs keep the terminal session
charged through store shutdown until producer release.

The internal graph core retains borrowed originals and capture snapshots once,
uses generation-local monotonic observation references, and records contiguous
classified coverage with deduplicated owner edges. Every discovered contribution
intersects its owner's evidence before resolution. Completion freezes copied
metadata and local verdicts without detaching raw originals. Ordered leases wait
for complete coverage and resolved owners, retain summary references through
release, and distinguish message-only coverage from controls, unavailable or
encrypted bytes. Native closure is independent of parser completion. Descriptor,
range, edge, common evidence, metadata and lease allocations have checked quota
reservations; tests cover two/three owners, delayed completion, exact limits,
foreign/stale references, exhaustion and shutdown with a live lease.

Native integration remains open. The store still uses the existing completion
path; the graph is not yet the active raw-owner index. Wiring capture registration,
all available native ranges, owner resolution, reply obligations and atomic ready
acquisition into that path is the next required work. Full shared best-effort and
reliable-spool traces, revocation through native shared ownership, late history,
LI handling and producer-wide physical accounting remain unqualified. No wire,
storage, dependency or performance acceptance target change is introduced.

The core also has an explicit native-proven final-reply reference operation.
It binds a server-direction original to an existing resolved, native-open owner
without intersecting or replacing completed-message evidence. The reply retains
its own captured snapshot for subsequent grouped selection. Unknown, unresolved,
closed or retired owners refuse; metadata and policy hints cannot manufacture the
native command association. Native wiring must distinguish these reply references
from contributions that establish a message's completion proof.

An actual native producer regression queues selected originals across EOF and raw
store shutdown. Proof metadata remains charged while queued and releases exactly
once on successful sealing, withdrawal before sealing or producer close. Native
raw/source/selection regressions and the full affected package race suite pass.

Validation for this increment: `make GOFLAGS=-p=2 test build-matrix verify-no-li`
passes, including the distributed integration suite, LI tests, supported binary
and package partitions, vetting and non-LI exclusion. The final affected email,
hunter, forwarding, pipeline/adapters, analyzer and processor race suite passes.
Focused graph and native queued-proof regressions pass under race five times.
Manual content is unchanged. CUDA link/device, live capture and native Windows
checks are not claimed.

### Native retained-original activation

Native hunter capture now registers the already retained raw packet and immutable
capture snapshot with the scoped graph before reader handoff. Capture-ordered
ranges assign every discovered owner, including partial-original contributions,
before parser completion can freeze that owner's common evidence. The queue
releases a ready prefix once; shared originals are never sliced or requeued.
Packet counts and raw bytes transfer to the existing detached lease once.

DATA_END ranges carry an explicit native reply-reference marker. Authorizing
MAIL/RCPT/DATA replies contribute message evidence; final replies instead retain
their originating owner without changing completed-message evidence, even when
capture outruns parser completion. Replies to parser-abandoned envelopes retain
that native association without aborting the replacement transaction. A bounded
native closure frontier accounts for the active envelope, DATA and queued replies.
Owner summaries retire only after parser resolution, native closure and all
original/lease references settle. Retired history becomes unavailable rather
than borrowing a new transaction's selection.

Completed-message selection uses every owner independently. Native traces verify
shared client and server originals across two transactions and connected chains
of three completed transactions. A single original containing three replacement
MAIL owners verifies abandoned bytes cannot inherit the final envelope's fields.
Server-first roles and sequence wrap preserve the original bytes, timestamps,
link types, capture scope and monotonically ordered source records.

Independent captured IP or empty-policy evidence may publish fully classified
originals before pending owners complete when there is no local positive filter.
The graph retains those originals' common evidence for future message selection.
The early branch makes a separately reserved independent-only snapshot under the
store lock; it copies no message candidates and remains charged during concurrent
abort while selection is outside that lock. A barrier test proves the charge
survives after the original selection is released. Producer proofs have their own
reservation and final admission/seal guard. Detached originals refused before
producer handoff now contribute one exact local loss, including resource refusal;
transport errors remain transport-owned.

Actual native tests exercise disjoint owner alternatives with empty flat IDs,
common-rule intersection, one nonmatch, unresolved owners, all-owner local
conjunction, early IP, withdrawal/re-addition, newly added rules, local lifetime
replacement and revocation after admission but before sealing. Reliable tests use
the real policy coordinator, startup capability finalizer and local packet spool,
checking unchanged capture generation for qualified ordinary updates, original
custody once and truthful shared metadata. README/manual text and Catalan/German
translations describe the available behavior.

The preceding sections are historical increments; statements that native graph
activation remains future work are superseded here. This does not complete the
whole qualification matrix. Exhaustive reset/rejected-DATA/STARTTLS/fault
transitions, explicit blocked completion and reservation-exhaustion paths, task-specific LI delivery and the
broader telemetry/physical-accounting requirements remain open above. No wire or
storage format, dependency or performance gate changes are introduced.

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

### Retained retransmission ownership and integrity

Every accepted raw observation is registered before native reassembly can trim a
duplicate without delivering another scatter/gather callback. Retired-prefix
classification can reuse a still-live earlier original only after byte equality
is checked, using its actual retained owner edge. Pending, completed and
native-closed owners keep the same identity; replay never changes their common
message evidence. A partial retransmission's novel suffix contributes its capture
snapshot once. No payload clone or unbounded history cache is introduced.

The live registry includes originals leased to an external producer. Integrity
preflight checks those bytes after parser readers release them, counts differing
incoming bytes once across duplicate retained sources, fences subsequent reader
handoffs and rejects the whole conflicting incoming observation. Already admitted
external publication can finish. Abort and Close retain its raw/proof charges
until that publication returns; queued originals and the rejected incoming
observation each receive their own loss accounting.

After the last raw source is released, summaries cannot recreate historical
message authority. Late originals receive unavailable semantic ranges; an
independently captured IP predicate can still qualify them subject to the local
content guard. Tests cover complete and partial retransmissions across owners,
pending and completed owners, withdrawal/re-addition, released history, SYN and
sequence wrap, opposite directions, descriptor refusal and blocked external
publication. Native tests preserve bytes, capture facts, order, truthful metadata
and single custody. Broader tuple/epoch replacement, exhaustive failure and
exhaustion cases, blocked completion and task-specific LI coverage remain open.

Validation for retained retransmissions: `make GOFLAGS=-p=2 test build-matrix
verify-no-li` passes, including the full integration suite, LI tests, supported
non-CUDA binary/package partitions and vetting. The affected capture, reassembly,
email, hunter and its forwarding/connection/filtering packages, pipeline/adapters,
analyzer and processor race suites pass. Focused graph, native retransmission and
blocked-publication regressions pass under race three times. Manual content is
unchanged. CUDA link/device, live NIC and native Windows checks are not claimed.

### Rejected DATA envelope lifetime and control selection

An initial DATA rejection previously reset the parser envelope while native
transaction ownership retained its original MAIL offset. Native regression
traces reproduced both lost address selection and missing sender/recipient
metadata on a later subject-selected DATA retry. DATA rejection now preserves
the envelope, retained command input and cumulative pending-byte accounting,
clearing only DATA/header/body state. A subsequent recipient joins the same
envelope; each retry continues to consume the configured pending limit.
General factory and bounded-reader tests cover this shared SMTP behavior.

Native hunter traces qualify address/subject selection across temporary and
sequence-error DATA replies, recipient addition and multiline approval. Additional
original-by-original tests qualify coalesced RSET/replacement MAIL, rejected
DATA/replacement MAIL and failed STARTTLS followed by valid mail. Control and
abandoned originals cannot inherit the later subject; independently captured IP
authority stays flow-only, with the mandatory local content guard preserved.
The entire control-transition row remains open for the remaining reset/fault
combinations.

A separate same-package native scheduling test holds the existing generation
publication mutex before the first parser completion can resolve its owner.
Capture still classifies all ten originals across three transactions, with three
unresolved owners, complete range coverage and configured raw/metadata bounds.
After release, eight payload originals publish once in capture order; shared
originals have flow-only metadata and singular originals retain truthful message
metadata. All raw, selection and graph accounting drains. The test uses a bounded
fixture provider and a positive local content selector, without production hooks;
it does not replace actual Hunter selection/producer qualification.

Validation for DATA retry/control scheduling: `make GOFLAGS=-p=2 test
build-matrix verify-no-li` passes, including full integration, LI tests, supported
non-CUDA binary/package partitions and vetting. Affected email, hunter and its
forwarding/connection/filtering packages, pipeline/adapters, analyzer and processor
race suites pass. Focused retry/control and deferred-completion tests pass under
race three times. Code review found no actionable defect in this increment.
Manual content is unchanged; CUDA link/device, live NIC and native Windows
execution are not claimed.

### Explicit parser termination before cleanup

SMTP readers now return separate outcomes for clean EOF, opacity, cancellation,
an existing integrity fence and a newly detected parser failure. Resource
refusal, non-EOF source errors, unrepresentable body accounting and refused
handoffs cannot become clean EOF merely because native FIN arrived first.
Failure detection fences both directional handoffs and interrupts their readers,
then records the scoped store abort before closing the parser reader. The worker
still pins its session throughout that sequence; failure recording never waits
for the publication mutex. Already admitted callbacks retain their existing
completion and lease lifetime.

Hunter teardown uses the explicit result to gate independent EOF and final graph
publication. Generic and multi-protocol SMTP factories retain the same worker
admission lifecycle and share the directional failure fence. Clean partial final
lines remain unavailable EOF input rather than fabricated complete messages;
prior cancellation or an existing integrity failure keeps its original terminal
owner.

A deterministic native test captures a fully framed body that exceeds the
configured parser transaction budget while native control framing remains within
its bound. With FIN queued before parser release and with the parser failing
before FIN, the result is one parser abort, exact queued-original loss/control
accounting, no completed-message output and zero final raw/proof/metadata
retention. Reader tests verify both directions stop admitting handoffs and their
pumps exit; outcome tests distinguish partial EOF, source failure, cancellation
and resource refusal, including failure notification before source close.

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

### Directional QUIT termination and retained originals

QUIT ends client command interpretation at its captured line end. The server
continues associating responses to commands captured before QUIT, including
multiline and final DATA replies, until the actual queued QUIT reply completes.
Only then does its directional cutoff apply. Same-original suffixes and later
post-QUIT bytes become unavailable ranges. They allocate no SMTP commands,
DATA decisions or line buffers and cannot acquire a forged message owner.
Earlier pending replies preserve their owner references without changing common
message evidence. QUIT text in DATA or an AUTH continuation remains content.

Both parser workers keep their existing native/store lifetime pins and drain
terminal input in fixed-size chunks until EOF or failure. A terminal graph drain
runs through the existing reader handoff gate without releasing earlier reader
evidence. It then releases only its consumed chunk, preserving earlier captured
approval ranges until a delayed message completion no longer needs them.
Publication remains outside native capture callbacks and retains policy, local
selector and producer guards. Independent packet authority can publish intact
post-QUIT originals with flow-only metadata; message selection cannot authorize
a mixed message/QUIT/tail original.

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

### Accepted STARTTLS retains independently authorized encrypted originals

Accepted STARTTLS now transitions both parsers to the bounded terminal drain at
their exact plaintext cutoffs. The server still parses the matched complete 220
reply, including multiline framing; same-original encrypted tails and later
packets are classified encrypted and receive no message authority. Native
admission no longer skips opaque raw packets or rejects FIN because a synthetic
completion closed the readers. Generic and hunter readers keep their existing
worker pins until actual native EOF, cancellation, expiry or failure. Final graph
publication and ledger release use that real lifecycle.

The successful native reply advances the abandonment frontier to the STARTTLS
command end. Only the ordered client parser transition resolves unfinished older
envelopes, after earlier client message completions have run. Server read-ahead
cannot abandon a valid earlier message. The existing reset and terminal hooks
preserve capture-time authority, local selectors, exact original custody and
producer admission/seal checks. Independent IP selection can publish whole
encrypted originals before FIN with flow-only metadata; mixed plaintext/control/
encrypted originals cannot borrow a prior message's sender or subject.

Actual native tests cover completed-message/STARTTLS sharing, standalone and
server-first capture, multiline acceptance, later forged MAIL/DATA text, subject
and address rules, independent IP and mandatory local content selection. They
verify earlier valid singular metadata, before-FIN encrypted packet sealing,
long non-newline binary input beyond the parser line budget, cancellation without
FIN, and abandoned plaintext-envelope release before FIN. Premature client
plaintext before the captured acceptance aborts the generation. The legacy
message-only fixture now supplies actual FIN and verifies zero final retention
instead of expecting opacity to close native readers prematurely.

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

### Reset reply timing and detached proof refusal

Native producer traces now qualify both old replies captured before abandonment
and old replies captured only after an actual parser-abandonment barrier. RSET
coalesced with a later MAIL/RCPT/DATA and replacement MAIL preserve the later
transaction while the earlier owner becomes unavailable. Existing abandoned-reply
binding retains the old command association without changing common evidence;
no production fix was needed. Subject/address selection cannot authorize an old
or mixed response. Independently captured IP evidence may select the entire mixed
response with flow-only metadata, subject to the local content guard. Tests check
exact direct/inherited IDs, truthful replacement-envelope fields, original capture
facts, ordering, single publication, zero loss and final reservation release.
Together with the earlier DATA-retry/replacement and QUIT cases, this qualifies
the exact reset-boundary row above; the broader fault matrix remains open.

A same-package native test exercises the actual detached graph publication path
with a bounded fixture provider requesting a proof larger than one configured
content, session-byte or aggregate-byte envelope. Two captured transactions and
normal FIN are queued before parser completion. At proof preflight, exactly one
raw original is detached and its accounting is still live. Reservation refusal
occurs before grouped selection construction, reports one selection-limit abort,
and counts the detached observation plus queued successors exactly once; already
discarded control originals remain separate. Every raw, selection and metadata
reservation drains. A later healthy session using the same tuple in another
capture scope completes without collateral loss. This qualifies that specific
resource-failure stage, not all graph or provider reservation classes.

Validation for reset timing and proof refusal: `make GOFLAGS=-p=2 test
build-matrix verify-no-li` passes, including integration, LI, supported non-CUDA
binary/package partitions, vetting and non-LI exclusion. The email and hunter
(including forwarding, connection and filtering) race suites pass. Focused native
reset/replacement and detached-proof-refusal tests pass under race three times.
Review found no actionable issue. Manual content is unchanged; CUDA device/link,
live NIC and native Windows execution are not claimed.

### Snapshot admission reservations and safe graph gauges

Snapshot construction previously ran outside the store mutex with only a
calculated budget. Concurrent admissions could spend the same aggregate or
session remainder before either result was charged. The store now pins a raw
span and packet slot before allocation-free budget preflight, validates the
result against current capacity, then reserves the snapshot bound before calling
the constructor. Admissions pin their session through abort, expiry, EOF and
store close; result rejection or admission transfers/releases every charge once.
Provider replacement is rejected while an admission is in flight. A result cannot
exceed its original offered bound even if another reservation has since released
capacity. Existing packet and content limits include concurrent admissions.

The hunter and local email wrapper implement allocation-free exact snapshot
budgeting. Sizing and construction use the same policy scan, and construction
checks its reserved bound under the policy lock. Policy growth between calls
therefore refuses allocation beyond that bound. Providers without this capability
retain a conservative available-envelope reservation. Exact production budgeting
avoids reserving unused content capacity that concurrent parser work needs.

The existing owner-local buffer snapshot now includes allocation-free gauges for
retained graph originals, owners, unresolved owners, owner links, classified
ranges, leases and pending shared originals. Pending means a queued original
with at least two known owners and incomplete coverage or an unresolved owner;
ready originals waiting behind predecessors are excluded. Detached originals and
closed graphs remain visible until lease release. Gauges contain counts only.
Tests exercise the actual hunter pending-owner boundary and store lifecycle
transitions, including independent publication with unresolved owners.

Concurrent allocation, invalid budgets/results, original-offer enforcement,
provider replacement, packet/content limits and terminal cleanup have focused
regressions. Complete physical backing/queue/decoder accounting, other reservation
classes, broad terminal-fault qualification and LI integration remain open.

The all-tag qualification also exposed a downstream flush race: after detaching
an earlier batch under the batching mutex, selection release ran outside that
mutex while another flush could deliver a newer batch first. A dedicated sealing
mutex now covers detachment, final proof release and sink or queue admission.
Release remains outside the batching mutex; release callbacks cannot recursively
seal or mutate capture policy. A deterministic regression failed against the
prior implementation for both direct sink and memory-queue custody by blocking
the earlier proof release and observing the newer batch overtake it.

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

### Queue backing ownership and task-routing boundaries

The mail store now charges packet and selection array capacity through the
existing metadata, session-byte and aggregate-byte envelopes. Queue growth uses
checked deterministic capacities and reserves the entire new arrays while the
old arrays remain live. Only after copying does replacement release the old
backing charge. Compaction preserves its full capacity charge while any retained
original remains. A graph prefix can leave a small tail referencing the original
large allocation; that allocation remains charged until the last tail detaches,
whose singleton lease arrays are covered by the existing graph bridge budget.

Legacy classification pre-counts exact selected/remaining capacities, reserves
both arrays plus its lease descriptor before allocation, and transfers their
charges to the appropriate session or lease. Aborts and failed construction
release each reservation once; external lease arrays stay charged through EOF,
abort, store close and intentional discard until their owner releases them.
Incoming snapshot reservations shrink only unused provider headroom before queue
growth; the actual snapshot stays charged throughout that allocation.

Scope-key sizing no longer calls an accessor that decodes and allocates a layer
array before admission. An allocation-free retained-text accessor reports the
actual identifier and encoded-layer extent, with exact VLAN-sized key admission
regressions. It excludes fixed descriptors and does not claim unique ownership
for copied immutable scope text.

Native two/three-owner hunter traces now feed exact emitted filter provenance
and original bytes to the real LI manager's task lookup. Synthetic SIP task IDs
are deliberately paired with email selectors only to qualify this lookup
boundary: shared originals with disjoint owner rules route to no individual
task; a predicate common to all owners routes only to its task. Singular originals
keep their truthful owner claims. SMTP targets and X2/X3 encoding remain
unsupported, and no VoIP metadata is invented. Signed capture authority and full
SMTP LI delivery are not established by this fixture.

Complete session/provenance/decoder/ancillary backing accounting and legacy
common-proof construction preflight remain open, alongside the broader fault,
lifecycle and signed-authority requirements above.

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

### Legacy common-proof construction and bounded abort diagnostics

Legacy classification now constructs independent common evidence even for its
first contributor. Each intersection reserves the smaller input representation
before allocation while the old common result stays charged. The result must be
nonnull, successful, nonnegative and within that bound. Unused headroom and the
old result release only after replacement succeeds. Failure releases temporary
arrays and proof reservations before loss notification; success transfers the
final retained common charge from metadata to lease selection custody without
charging it twice. External lease release still owns final cleanup after EOF,
abort or close. Existing packet order, local lifetime and selection semantics
remain covered by shared-consumer regressions.

Buffer snapshots now expose fixed numeric `abort_reasons` fields. One session
contributes its first abort cause once, even if another loss or shutdown follows.
Unknown caller text contributes only to `other`; no reason string is added to
the diagnostic schema. Counts persist for the buffer-store lifetime, use session
units, and saturate with a sticky marker when an increment cannot be represented.
The true fixed cause is classified before legacy callback text bounding, so a
small content budget cannot turn a known fault into an unknown diagnostic cause.
Existing callback behavior is preserved. Packet loss and intentional nonmatches
remain separate observations.

Tests inspect reservations during first/replacement construction, prove refusal
before construction under each configured content/session/aggregate envelope,
exercise malformed and intermediate results, and retain charges through external
lease lifetime. Diagnostic tests cover real queue/packet capacity faults, first
cause, expiry versus shutdown, text privacy and saturation. Complete session,
provenance, decoder and ancillary backing accounting and the remaining lifecycle,
signed-authority and fault matrix requirements remain open.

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

### Session identity reservation and registry ownership

Session admission now reserves the fixed session descriptor, owned flow text and
retained scope text before allocating or cloning. Scope text is charged
conservatively per session even when immutable backing is shared. The charge
uses existing session and aggregate byte limits; it does not consume the parser
and proof content envelope. Key text still satisfies its existing bounded
representability check. A refusal allocates no session and spends no generation
ID. Existing defaults and wire/storage formats are unchanged; small byte budgets
can now refuse a session whose identity footprint would exceed them.

The private session registry is an intrusive doubly linked list. Its links are
part of each charged descriptor, avoiding unaccounted map backing. Membership
and retirement remain constant-time through the store pointer and registered
flag. Expiry and close preserve their next entry before unlinking, and stale
handles cannot retire or uncharge replacements. Registration ends only after
workers, admissions, metadata and detached leases release their ownership. Empty
sessions and failed-generation barriers therefore retain their fixed charge
until retirement; subsequent termination calls cannot release it twice.

`retained_session_bytes` identifies this subportion of retained metadata and total
bytes. Focused tests qualify exact aggregate/session admission, identity cloning,
zero-allocation refusal, ID preservation, scope isolation, mixed list retirement,
expiry/close and all existing owner pins. Existing resource fixtures now include
the exact key footprint without changing their content limits or failure stages.
Native proof-retention assertions exclude fixed session bytes so identity alone
cannot satisfy their evidence. Per-packet provenance, decoder, ancillary and
other retained backing accounting and the broader fault/authority matrix remain
open.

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

### Remaining per-original backing work

The store now carries an original's raw-byte and source-identity charge in its
owned packet representation, through queue compaction, graph detachment and legacy
leases. Its metadata portion covers the owned descriptor, cloned interface and
source-path text, provenance descriptor/path, exact packet/provenance ancillary
arrays, recognized capture-stamp descriptors/scope text and independently
owned attached RADIUS observations. Unknown ancillary referents and decoder
layer/application backing still need reservations. Their charges must extend the
same carried contract rather than reconstructing raw length at transfer
boundaries.

- [x] Reserve and detach complete attached RADIUS observation backing before callbacks/cloning; retain the charge through queueing, cancellation and both lease paths until final release.
- [x] Introduce an owned-original representation with an immutable retained-size contract; use that charge in buffer admission, discard, graph acquisition and legacy acquisition/release.
- [ ] Reserve source identity/provenance metadata before cloning and define ownership of ancillary elements and RADIUS backing. Preserve immutable source facts and detach mutable backing rather than silently dropping it.
- [x] Enforce the encoded SMTP preview byte bound without splitting UTF-8 characters or changing raw capture bytes; verify opt-in, observed size and routine diagnostic privacy.
- [x] Preserve empty body lines and per-transaction preview reset; verify real native keyword selection uses only the retained preview.
- [x] Own local content-filter pattern arrays independently of caller configuration; qualify native selection after caller-only mutation.
- [ ] Bound retained decoder allocations for all supported link types, IP/TCP options, IPv6 extensions, nested frames, application records and decode failures. Do not use a raw-length estimate as exact accounting.
- [ ] Qualify metadata refusal before construction, overlapping admission, detached callbacks, abort and final retirement under the existing configured byte envelopes.

The existing offline decoder's plain-packet fast path falls back to eager
gopacket decoding for other inputs. Reusing that path alone would leave its
fallback allocations unaccounted. Re-decoding raw bytes in packet getters would
move allocations into callbacks and would not establish a reservation contract.
A complete solution must cover those paths as well as ordinary Ethernet/TCP.

The `GetBufferStats` snapshot now feeds local native SMTP diagnostics. The
older `smtpStreamFactory` periodic log belongs to a different factory and does
not cover `hunterMailFactory`; native sampling uses its own existing cleanup
ticker and final shutdown. Remote hunter status has no generic diagnostic map;
its wire format remains unchanged by this local logging addition.

- [x] Publish safe native SMTP snapshots through the existing debug logging controls, outside ingress/store locks, and verify periodic/final sampling, disabled logging, retained leases and absence of content or arbitrary reason labels.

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

### Decoder reservation implementation direction

The local `third_party/gopacket` fork is the appropriate boundary for a complete
retained decoded snapshot. `PacketBuilder.AddLayer` is too late to reserve decoder
allocations, and `Packet.Layers()` can materialize lazy layers. Protocol graphs
include private TCP port/option/checksum state, nested DNS arrays, SIP maps and
private decode-error backing. Registered decoders can also replace built-in
behavior. Neither raw-length multipliers nor an Ethernet-only clone establish
the required ownership contract.

- [ ] Define a packet-level retained snapshot contract in the local fork that preserves ordered layers, concrete typed layer views, shared layer identity, error semantics and existing formatting behavior. Account packet descriptors and layer containers.
- [ ] Provide paired size/clone operations inside the owning layer packages, including private fields, exact slice/text backing, maps and pseudoheader references. Generated field coverage can prevent newly added layer fields from silently escaping ownership rules.
- [ ] Keep lazy materialization out of the store's allocation-free size walk; establish its upstream reservation before decoding. Preserve the current eager path and supported custom decoder behavior.
- [ ] Specify retained ownership for extensible decoder/error values as well as built-ins. Resolve missing contracts explicitly without silently dropping views, re-decoding in getters, or declaring a restricted link subset complete.
- [ ] Reserve temporary clone identity tables and map backing as well as final retained state; transfer the complete charge through the existing original/lease contract and verify malformed, nested and application cases.

This records the implementation boundary; no decoder accounting guarantee or new
input restriction is introduced by the preview fix.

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
