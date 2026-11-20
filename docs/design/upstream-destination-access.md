# Shared upstream destination ownership

An upstream event router owns one destination across all producer sessions. Its
private spool root contains the version-1 `destination-access.json` checkpoint,
the permanent ownership sidecar, a reserved downgrade guard, and the existing
hashed node/session child directories. The checkpoint binds the logical receiver,
pinned TLS authority and shared access state. It remains after child retirement
and complete drain. The owner holds its exclusive lock until every child handler,
sender and spool has stopped.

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

## Enable and remaining integration

Each block obtains a fresh generation. Known failed publication closes the current
owner's gate, and a failed reblock cannot be cleared by an older callback. Enable
requires an explicit caller decision, current authentication to the same bound
destination and an exact shared state comparison. Under router serialization,
legacy child blocks are cleared while the parent remains blocked; the parent CAS
commits last. Any failure leaves the parent closed. An unbound legacy owner cannot
authorize enable.

The router APIs do not authenticate. CLI intent, verified rejection classification,
connection-generation hooks, earlier producer assignment gates and administrative
purge remain open work. The implementation exposes no destination-access flag and
does not turn an arbitrary RPC status into revocation authority. Event wire bytes,
receipt inputs and child schema meanings are unchanged.
