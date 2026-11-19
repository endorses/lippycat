# Event loss observation

Event loss observations have different ownership and identity boundaries. Keep
them separate when diagnosing a stopped or idle producer:

| Observation | Meaning |
| --- | --- |
| Dispatcher `UnassignedRefusals` | Refusal/drop observations before a valid event identity exists. No event sequence range can be inferred. |
| Dispatcher `AssignedRefusals` | Refusal/drop observations with an allocated identity. These include retryable lossless refusals and sink fanout, so they are not unique or final lost-event totals. |
| Sink `LocalPending` | Volatile, unbatched loss metadata. Count-only observations and exact event coverage remain separate. |
| Spool `Pending` | Committed, unbatched loss metadata awaiting a bounded carrier. |
| Spool `Retained` | Loss observations in retained immutable carriers. Different carriers can cover the same event ranges; this is not a unique-loss sum. |

A loss message can contain both exact ranges and count-only observations. For
example, a count of five with union coverage of three event identities contains
two count-only observations. The sink preserves both parts, including overlapping
input ranges, without manufacturing event identities for the count-only part.
Explicit flush can create a loss-only carrier without an ordinary event.

Atomic batch rejection preserves the caller's existing custody. Already
identified input can be retried unchanged and does not generate a final loss
proof merely because queue admission failed. If a dispatcher allocates an
identity internally and then rejects the batch, that identity is inaccessible
through the caller's original unassigned input. Exact drop observers receive
those locally allocated identities. Lossless cancellation follows the same
distinction.

Dispatcher cumulative counters saturate at the unsigned 64-bit maximum rather
than wrap. `Stats.CountersSaturated` is sticky for the dispatcher epoch and covers
enqueue, sink fanout, queue drops, sink errors and refusal observations. The
separate `RefusalCountersSaturated` marker describes only the two identity-stage
refusal counters. An exactly representable maximum remains exact until another
positive addition overflows. Saturation changes neither admission nor delivery,
and does not suppress exact drop notifications or create a final loss proof.
Stats reads leave the counters, queue and markers unchanged.

Hunter queue-loss sampling uses a saturating sum of dispatcher and sink drops,
retains the cumulative collector history when the dispatcher is replaced, and
carries dispatcher overflow into the collector's existing saturation marker.
Tap's virtual hunter status likewise retains observed dispatcher saturation in
the native source marker. These observations preserve existing event-attempt
and fanout units; they are not additional lost-packet totals.

`eventspool.Spool.LossMetadataSnapshot`,
`eventforwarding.Sink.LossMetadataSnapshot`, and
`eventforwarding.Client.LossMetadataSnapshot` read diagnostic metadata only.
They do not flush, expire, assign identities, clone event payloads, retry cleanup,
offer records, acknowledge custody, or change flow control. Snapshots separate
count-only observations, exact coverage cardinality, and range units by kind.
They also retain producer/session scope, metadata capacity usage and limits,
sequence/frontier values, and closed, checkpoint-blocked or uncertain state.
A failed recovery marks the diagnostic contents unavailable: an empty partial
load cannot prove that custody drained.

Terminal batch-sequence exhaustion does not hide local pending metadata, even
after the final usable carrier was created and no later ordinary event exists.
Snapshots remain readable during PAUSE, disconnection and spool closure.
Closed snapshots describe the last locally held metadata, not current storage
custody after exclusive ownership has been released.
Reading local pending metadata does not make it durable. A saturated summary is
a lower bound; unrepresentable local count-only totals stop sink serialization
instead of wrapping or emitting an inaccurate exact count. A client owns one
producer sink for its lifetime; duplicate attachment is rejected so a replacement
diagnostic pointer cannot hide the previous sink's pending responsibilities.

Loss callbacks run synchronously in their original order after sink metadata and
kind locks are released. They can read their own client's metadata snapshot.
Mutating sink reentry remains unsupported: one operation retains mutation
ownership until its notifications finish. No background notification worker or
cross-operation notification queue is introduced.

Hunter heartbeats publish these observations as version 1
`HunterStats.event_loss_status`. Processor status and topology retain detached
copies; `lc show hunter` includes the nested JSON and remote TUI statistics show
the separate populations. Absent telemetry and unsupported versions are
unavailable. A supported message with no producer or dispatcher reports no such
owner. Collector and dispatcher counter epochs are independent of the durable
producer/session identity. A health-only heartbeat retains the prior observation;
a new registration or stats-bearing legacy report clears its availability.

In event-forwarding mode, a terminal source fault freezes the current
registered heartbeat lane before
source cancellation. Policy receivers, capture and event-dispatch work stop
before one final bounded report uses that same registration. The control owner
then cancels and joins before spool ownership is released. No replacement
registration is attempted for telemetry. An absent lane, transport failure or
caller cancellation can prevent publication; the send failure never replaces
the first terminal source cause. This is a best-effort observation, not a
receipt for the pending events.

The supported outbound spool is persistent even when receiver ingress uses the
`memory-only` profile. The wire's durability qualifier belongs to the sender's
actual spool, not the receiver profile. Local pending metadata remains volatile.
Existing cumulative stage counters and independently negotiated loss-only
reports retain their own meanings. Do not add their populations together or
treat a status snapshot as a delivery receipt or proof of freshness.

Focused tests cover count-only and mixed loss preservation, explicit loss-only
flush/restart, partial identity allocation, retryable identified batch and
lossless refusal, terminal sequence exhaustion, count saturation, duplicate sink
refusal, failed recovery, capacity limits and callback snapshot reentry. Purity
checks compare stored file hashes, metrics and offer frontiers before and after
observation.
