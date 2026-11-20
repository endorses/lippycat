# Event destination-access storage and offer ownership

The event spool persists destination access separately from immutable session
policy. This is an internal storage and forwarding foundation. Command settings,
authenticated rejection classification, explicit operator re-enable and shared
destination ownership across upstream route creation remain unfinished. There is
no user-facing destination-access flag or administrative purge operation.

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
existing terminal failure path. Future producer hooks must stop assignment at the
earlier admission boundary where applicable.

Authentication rejection hooks must close a rejected channel. This foundation's
permission for payload-free controls does not authorize sending on that channel.
Administrative purge, end-to-end command authorization and destination-wide
upstream block inheritance are not established by these internal APIs.
