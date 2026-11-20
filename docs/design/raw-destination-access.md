# Raw destination-access checkpoint ownership

The raw packet spool has an internal destination-access gate, distinct from
packet selection, flow control and transport reachability. This is a storage and
transport foundation. Command configuration, authenticated rejection handling and
operator re-enable are not connected yet; there is no user-facing access flag.
Event-spool access persistence and administrative purge remain separate work.

## State and recovery

`packetspool` owns the optional `DestinationAccess` checkpoint field. Its value is
a version-1 `destinationaccess.State`: enabled or blocked, a bounded symbolic
reason, and a generation. A legacy checkpoint without this field means enabled.
Once written, the field remains present after enabling and capture-epoch rotation.
Provenance and retirement updates preserve it too.

The extension does not change the meanings of raw checkpoint base versions 1–4.
Earlier readers reject the unknown field through their strict JSON decoder before
recovery cleanup. Downgrading such a store is unsupported, including after it is
enabled or emptied. Do not remove the field or restore an earlier checkpoint:
those changes can discard access decisions and custody history.

The existing private or encrypted checkpoint transaction publishes access state.
It retains its not-committed, committed-with-error and uncertain outcomes. An
uncertain owner refuses further mutation until reopened. Invalid extensions fail
recovery without deleting record files or orphans. Errors contain fixed messages,
not untrusted reason text or credential data.

## Block and authenticated enable contract

`BlockDestination` serializes with enqueue and final payload admission. Every
valid request generates a fresh generation, including a repeated block. A valid
request also closes the process-local gate before entropy generation or checkpoint
publication. If publication fails without committing, admission stays closed for
that owner and its status reports a pending block; the old checkpoint remains the
committed authority. The caller must handle the error and stop production. After
reopen, only the actual durable checkpoint determines access state.

`EnableDestinationAfterAuthentication` does not authenticate. Its caller must
first establish explicit local enable intent and successful current
authentication to the same logical destination and receipt scope. The method
compares the full producer identity and exact captured blocked state under the
spool lock, then commits enabled state while retaining the generation. A later
block, epoch/session replacement or failed reblock invalidates an earlier enable
callback. Startup defaults, endpoint edits and transport recovery are not enable
authority. Future connection hooks must enforce this caller contract before
exposing the capability.

## Admission and custody

Blocked enqueue refuses before assigning identity or sequence, parsing a new
candidate, expiring records or adding loss. Status reads remain observational.
`Stream.Send` checks the current spool identity and gate after evidence validation,
immediately before registering its expected batch, incrementing attempt counters
and handing the payload to the transport. A previously selected or paced batch
cannot bypass that check. A payload admitted before blocking may finish its send
and receive its valid authenticated receipt; blocking cannot recall that admission.

`SendNext` parks ordinary payload admission while blocked without invoking its
pacing callback. Existing expiry and exact loss accounting continue before that
parking point. Receipts, loss confirmation and session retirement retain their
existing authority checks; blocking alone never deletes or relabels custody.
Loss-only progress requires a still-authorized transport. Future authenticated
rejection hooks must close a rejected channel rather than using this permission
to continue sending controls on it.

## Verification boundaries

The focused tests cover private/encrypted restart, repeated block generations,
stale enables, full identity mismatch, clone isolation, epoch/provenance/retirement
preservation, strict older-reader rejection and malformed recovery without disk
mutation. Publication injection covers not-committed, committed-with-error and
both recovered outcomes of uncertain writes. A failed reblock cannot be cleared
by an earlier successful authentication callback.

Transport regressions cover blocked direct send without expected-batch/counter/wire
publication, signed receipts for already admitted payload, duplicate-receipt
accounting, exact loss progress while parked, unchanged payload after enabling,
and a block arriving during pacing. These tests exercise the internal caller
contract; they do not establish command or end-to-end authentication integration.
