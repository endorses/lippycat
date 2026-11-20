# Shared upstream destination ownership

An upstream event router owns one destination across all producer sessions. Its
private spool root contains the version-1 `destination-access.json` checkpoint,
the permanent ownership sidecar, a reserved downgrade guard, and the existing
hashed node/session child directories. The checkpoint binds the logical receiver,
pinned TLS authority and shared access state. It remains after child retirement
and complete drain. The owner holds its exclusive lock until every child handler,
sender and spool has stopped.

Process and tap command controls and authenticated enable are wired to this
owner. Offline `lc rm event-spool --upstream-root` purges an existing stopped root
while preserving its binding and custody metadata; see the
[command guide](../../cmd/rm/README.md#event-spool).

## Initialization and recovery

Transport, binding, profile and retention settings are validated before root
provisioning. A preliminary read-only child preflight rejects incompatible legacy
custody before even creating the root ownership sidecar. After acquiring root
ownership, the router repeats that inspection before establishing shared authority
or starting any route. `eventspool.PreflightDestination` reads manifest, journal,
records and legacy policy without migration, synchronization, tail truncation or
cleanup. A persisted child block makes an initializing root blocked; an enabled
existing root also adopts any recovered child block before route startup.

The owner validates strict bounded checkpoint metadata, immutable binding and
layout before lock acquisition, then revalidates under the lock. Recovery
re-publishes the identical validated checkpoint through the existing securestore
transaction to settle visible durability. Wrong binding and malformed authority
are refused before that publication. Uncertainty stops subsequent mutations.

The root and hashed node directories require securestore's private ownership and
permission policy (`0700` or `0750`). Existing deployments with broader permissions
must stop their owner and correct permissions before upgrade. Session symlinks and
unexpected non-directory session entries are refused. New route provisioning uses
the same no-symlink directory checks. Root path identity is checked before child
creation and at admission; replacement latches uncertainty instead of joining a
different directory namespace.

## Downgrade fence and incomplete state

Older routers ignore regular root files, so a checkpoint alone cannot prevent
them from creating fresh sessions. The reserved directory
`!destination-access-format/!owner` contains an exact `manifest.json` with invalid
event-spool version/generation zero. Initialization syncs that guard before
publishing the shared checkpoint. It sorts before canonical hashed node names;
the established older loader reaches it first and refuses its unsupported format
before starting a producer sender. Current routers validate the complete guard
and exclude it from route enumeration.

Do not edit or remove authority metadata. Missing checkpoint with a remaining
guard, missing guard with a checkpoint, partial guard, or a remaining ownership
sidecar without either authority file is ambiguous and refused unchanged. A fresh
root without those artifacts may initialize after legacy preflight. An interrupted
bootstrap can therefore require explicit operator recovery or quarantine; it does
not silently default to enabled. Stop all previous owners before upgrade: the
guard prevents an older startup, not an already running older process.

## Admission and custody

`eventforwarding.Config.SharedDestinationAccess` carries the shared gate. Client
construction requires its immutable binding to match the client's destination.
Ordinary enqueue and final durable offer execute while holding the owner lock,
serializing every child with block publication. Network handoff follows admission;
an already admitted payload can finish after a later block. A newly created child
cannot bypass a block because it uses the same gate.

Loss-only enqueue, exact omission retention, carrier flush, expiry, independent
loss offer and valid cumulative receipt processing use a separate custody callback.
These operations are allowed during a healthy block but still require valid root
ownership and certain storage. They cannot write a child after root replacement
or after shared durability becomes uncertain. Callbacks acquire child ownership
under the parent lock and never reacquire the parent. Enqueue loss callbacks and
network I/O occur after admission-callback release.

Events assigned before a block retain exact omission coverage through the existing
sink; metadata/loss-only child creation remains available for drop-only sessions.
Ordinary sender parking and bounded expiry observe both local child and shared
access broadcasts. Independent loss reporting never advances ordinary cumulative
custody or retires an unsent payload prefix.

A route also owns a joined blocked-retention worker, independent of connection
availability or successful Open. It commits exact pending loss before deleting
expired payload and refuses deletion when the loss ledger is full or publication
fails. Concurrent sender maintenance uses the same parent/child serialization.
Cleanup-only failures remain retryable; mixed or storage failures stop route
admission, retain a terminal error and cancel its sender. Later assigned events
retain omission coverage and signal terminal sink failure. Flush, close and
retirement report the fault. The worker joins before child storage closes.

## Local intent and authenticated connections

Each block obtains a fresh generation. Known failed publication closes the current
owner's gate, and a failed reblock cannot be cleared by an older callback. Enable
requires an explicit caller decision, current authentication to the same bound
destination and an exact shared state comparison. Under router serialization,
legacy child blocks are cleared while the parent remains blocked; the parent CAS
commits last. Any failure leaves the parent closed. An unbound legacy owner cannot
authorize enable.

Process and tap expose `--event-destination-access enabled|blocked`, role
`events.destination_access` configuration and the exact
`LIPPYCAT_PROCESSOR_EVENTS_DESTINATION_ACCESS` or
`LIPPYCAT_TAP_EVENTS_DESTINATION_ACCESS` environment variable. Explicit controls
require bound event forwarding to a configured upstream and a persistent spool
root; invalid or ineffective settings fail before debug listeners or stores open.
Flag, environment and file presence are retained separately from the enabled
default. Omission never requests enable.

An explicit block is committed before child recovery starts senders. An explicit
enable request captures only the exact blocked state present at construction.
Each route also observes access before its authentication attempt. The forwarding
client verifies the actual stream's TLS chain, pinned leaf SPKI and logical
receiver, then validates accepted Open before invoking the enable callback. The
callback fences the live connection generation and commits the joint child/parent
CAS under router serialization. A newer block cannot be cleared by delayed Open
or reconnect. Later rejection requires another explicit request on restart.
Recovery publishes the complete child-route set under that same serialization,
including when a manager is already connected.

Only `Unauthenticated` or `PermissionDenied` returned by Send/Recv on that verified
stream carries authenticated rejection proof. Header failures, untrusted or
mismatched peers, arbitrary statuses, local callbacks and independent loss RPCs
cannot borrow it. The router verifies the connection is still current, cancels
its streams to release already admitted sends, persists a bounded block reason,
then requests reconnect. Generation replacement stays fenced during that attempt;
storage failure leaves the process-local block latch closed. No arbitrary error
text is stored as the reason.

Send EOF itself supplies no authorization evidence. On EOF, cancellation and the
sole receive owner preserve any actual verified terminal rejection, including
trailers after buffered controls. That reader joins before Serve returns; the
initial bound Open EOF path cancels before its sole status drain. Unbound Open
EOF does not gain a proof drain. This preserves observed terminal status without
granting local callbacks or separate RPCs the stream's authority.

## Offline administrative purge

[`PurgeEventSpoolRoot`](../../internal/pkg/processor/upstream/event_spool_purge.go)
opens only an initialized root with its original logical destination and authority
pin. It validates ownership, layout and every bound producer child, and acquires
the root and all child owners before committing a fresh shared `operator_block`.
It does not provision a root, migrate legacy storage or apply age expiry.

Each child's
[`PurgeForPolicy`](../../internal/pkg/hunter/eventspool/purge.go) then commits its
own fresh block, exact pending/embedded loss union and record retirement before
deletion. Original producer policies, identities, event/batch highwaters, offer
frontiers and the root downgrade guard remain intact. An empty root or child
still receives the fresh block fence; purge does not enable access or acknowledge
custody.

This operation is not atomic across child directories. Cancellation or failure
after root blocking leaves completed child transactions intact and the shared
destination blocked. Preserve the complete root and retry the root command:
remaining payload stays under its original custody, and retrying completed
children preserves their exact losses. A cleanup error may follow a committed
child mutation, so the reported completed-child count is not proof that other
children were unchanged. An uncertain child publication deletes no payload until
recovery establishes the complete old or new state. Loss metadata capacity
exhaustion preserves retained records. The root, guard, directories and keys must
not be deleted as a retry mechanism.

After restart, authentication and loss/receipt settlement retain their normal
authority while the root stays blocked. Payload production needs a separate
explicit authenticated same-destination enable. Direct child purge is refused by
the command; use root mode for processor/tap storage.

## Hunter event access

Hunter uses its existing exclusively owned event spool rather than the router's
multi-producer root checkpoint and guard. `--event-destination-access`,
`hunter.events.destination_access` and
`LIPPYCAT_HUNTER_EVENTS_DESTINATION_ACCESS` retain explicit presence independently
of the enabled default. Explicit controls require configured, bound event
forwarding with verified mutual TLS and persistent storage. Omission preserves a
saved block. Explicit blocked is persisted before connection workers or analysis.

The owner captures one exact startup block for an explicit enable request. Each
stream attempt captures the producer policy and access state before authentication.
Accepted Open runs the hook before accepted-kind and connection publication;
connection generation, current forwarder and the complete producer policy fence
the enable CAS. Producer replacement and reconnect cannot renew the request or
clear a later block. Sealed same-stream authenticated rejection persists through
the policy-qualified block CAS before generation disconnect. Storage failures are
terminal; stale callbacks cannot mutate replacement producer state.

The packet-analysis gate and atomic spool/producer assignment gate prevent fresh
event production during a block, including across producer replacement. Already
assigned events retain exact omission coverage. A joined worker maintains blocked
retention independently of connection setup, accepted Open or fresh production;
loss must commit before expired payload is deleted. Capacity and storage faults
retain custody and stop forwarding. Valid receipts and bounded loss-only delivery
remain available during a healthy block.

Reliable raw forwarding uses its separate
[fresh challenge authentication](raw-destination-authentication.md); a replayable
signed zero-sequence readiness receipt still cannot clear a saved block. Raw
packet purge uses the separate `lc rm packet-spool` command and store identity.
Event wire bytes, receipt inputs and child schema meanings are unchanged. These
access and purge paths do not complete broader lifecycle qualification or add a
production raw signed-denial issuer.
