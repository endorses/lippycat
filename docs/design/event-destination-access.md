# Event destination-access storage and offer ownership

The event spool persists destination access separately from immutable session
policy. Hunter command controls, authenticated stream callbacks and producer
admission gates use that state. Processor and tap upstream forwarding use a
[shared destination owner](upstream-destination-access.md) across producer
sessions. Offline purge is available through `lc rm event-spool`; see the
[command guide](../../cmd/rm/README.md#event-spool).

Hunter exposes `--event-destination-access`,
`LIPPYCAT_HUNTER_EVENTS_DESTINATION_ACCESS` and selected-file
`hunter.events.destination_access`, in that priority order. Values are exactly
`enabled` or `blocked`; omission does not request enable. Explicit controls
require configured bound event forwarding, persistent storage and verified mTLS.
Processor/tap root controls and their separate ownership contract are described
in the shared-owner document.

## Storage transition

Legacy sender storage versions `1` and `2` keep their existing interpretation;
absent access state means enabled. The first block publishes sender storage
version `3`, with a version-1 `destination_access` value. A fresh journal
generation and checkpoint establish the change atomically through the existing
large-transaction publication path. A failed publication preserves the preceding
authority; an uncertain write requires recovery before further mutation.

Unlike the strict raw checkpoint reader, older event readers accept unknown JSON
members. The event upgrade therefore changes both manifest and journal versions.
Older readers reject version `3`; an optional field alone would not protect a
persisted block. The new format requires valid access state and rejects unknown
metadata members. Legacy formats reject a hidden access extension, including an
explicit null. Malformed state is rejected before recovery repair or cleanup.

Every later transaction and checkpoint retains access, including drained session
reset. Large-transaction rollback restores it with the rest of custody state.
Enable does not remove the extension or downgrade storage. Do not delete access
metadata, restore an older checkpoint or open the directory with an older reader.
Sender storage version `3` is separate from receiver checkpoint version `3`;
this change does not alter receiver storage or any event wire schema.

Destination binding remains a property of session policy, independently of
storage version. An access-upgraded unbound legacy backlog cannot acquire a
destination from current configuration. Ambiguous backlog remains unchanged and
requires its existing explicit historical recovery procedure. Bound destination
and pinned authority remain immutable after drain.

## Blocking and enabling

`BlockDestination` closes the current owner's production gate before generation
creation or publication. Reasons come from the shared bounded enum. Each block
obtains a new generation, so an earlier authentication callback cannot clear a
later block. A known failed publication leaves a pending local gate even though
the committed checkpoint is unchanged. Same-handle recovery preserves a failed
reblock latch. After reopening, the actual recovered checkpoint is authoritative.

`EnableDestinationAfterAuthentication` requires a bound version-2 session policy,
the exact current policy value and the captured blocked state. It does not
authenticate: its caller must establish explicit local enable intent and current
authentication to the same logical destination and receiver custody scope. An
unbound legacy session cannot prove that authority. Policy or generation changes
invalidate delayed callbacks. Successful enable retains the generation and
storage version. Startup defaults and endpoint edits do not enable a store.

The [hunter runtime owner](../../internal/pkg/hunter/event_destination_access.go)
captures one exact startup block for explicit enable. Its connection hook runs
only after the current stream's TLS authority pin, destination and accepted Open
have been verified. Connection generation, forwarder and complete session policy
fence the callback; reconnect and producer replacement cannot renew the target.
Authenticated terminal rejection on that same verified stream blocks its current
owner. Bare statuses, unrelated RPCs and local callback failures supply no proof.

`DestinationAccessChanges` supplies a broadcast notification. Senders subscribe
before reading status, preventing a block or enable from disappearing between
state observation and an idle wait. Status and completion snapshots are detached
observations; neither expires data nor changes access.

## Payload admission and exact loss

Ordinary enqueue refuses while blocked before cleanup, record publication or
sequence changes. Validated loss-only carriers remain available. `MarkOffered`
checks retained payload under the same lock as access, including replay below an
earlier offered frontier. A blocked loss-only ordered offer cannot cross retained
ordinary payload that has never been offered. Independent loss offers use their
separate frontier and cannot authorize cumulative retirement of an unsent prefix.

The forwarding loop parks ordinary payload without consuming pacing. A block
arriving after selection is checked again at final durable offer admission. A
payload admitted before blocking may still finish its send and receive its valid
receipt. Cached payload retains its original bytes and identity after enabling.
Independent loss reporting continues only on an authorized transport and does
not delete the ordinary unsent prefix. A legacy connection without an independent
reporter keeps that coverage locally until ordered delivery can proceed.

`MaintainRetention` explicitly expires the bounded retained set without a new
enqueue. Exact event omission coverage and removal commit together before file
deletion. The blocked forwarding loop invokes maintenance and wakes periodically;
it also observes access broadcasts when otherwise idle. Pending losses remain
owned by the spool until the existing producer/carrier owner flushes them. A
client with no carrier owner cannot invent a batch identity to send those losses.
Configured loss-capacity exhaustion refuses removal instead of discarding evidence.

An event already assigned by the dispatcher when blocking occurs retains its
exact transport omission. This soft block does not permanently poison the sink;
later authenticated enable can resume with the next event and unchanged batch
sequence, carrying the gap. Persistence faults still stop the sink through its
existing terminal failure path. Hunter's packet-analysis gate and atomic
spool/producer assignment gate stop fresh unassigned production during a block,
including across producer replacement.

Authenticated rejection closes the rejected channel before block publication.
Permission for payload-free controls does not authorize sending on that channel.

## Offline administrative purge

With runtime producers and senders stopped and joined,
[`OpenForAdministration`](../../internal/pkg/hunter/eventspool/administration.go)
opens an existing bound store without provisioning or legacy migration. It
validates the original destination/authority before recovery repair or cleanup,
disables age expiry and anchors administrative writes to the owned directory.

[`PurgeForPolicy`](../../internal/pkg/hunter/eventspool/purge.go) compares the
complete version-2 policy, access state and last batch sequence before mutation or
storage fault reporting. One transaction publishes a fresh `operator_block`, the
normalized union of pending and embedded loss coverage, and retirement of all
current records, including loss-only carriers. It preserves source/session
identity, event/batch highwaters and existing offer frontiers; purge does not
invent events, ACKs or offers. Repeated exact ranges are retained once. The final
loss metadata must fit the existing bounds before any payload is deleted.

Even an empty purge creates a fresh block generation. Failed preparation or
publication keeps local admission closed; uncertain publication deletes no
records and requires reopen. A committed purge can report a later cleanup error
while the block and loss coverage remain durable. Restart with the same binding
permits normal loss-carrier publication and valid receipt settlement while
blocked. Separate explicit authenticated enable is required for payload
production. Processor/tap roots must use
[`PurgeEventSpoolRoot`](../../internal/pkg/processor/upstream/event_spool_purge.go),
not direct administration of an individual child; partial root retry is described
in the [shared ownership contract](upstream-destination-access.md#offline-administrative-purge).
