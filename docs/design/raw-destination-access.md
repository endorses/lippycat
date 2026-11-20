# Raw destination-access checkpoint ownership

The raw packet spool's destination-access gate is wired into hunter command
configuration, fresh authentication and native/capture activation. It is distinct
from packet selection, flow control and transport reachability. Hunter exposes
`--destination-access`, `LIPPYCAT_HUNTER_DESTINATION_ACCESS` and selected-file
`hunter.destination_access`, in that priority order. Values are exactly `enabled`
or `blocked`; omission never authorizes clearing a saved block. Explicit use
requires reliable packet forwarding, persistent storage and verified mTLS.

Offline administrative purge is available through `lc rm packet-spool`. See the
[command guide](../../cmd/rm/README.md#offline-spool-purge) and
[fresh-authentication contract](raw-destination-authentication.md). The current
production authority issues grants only; signed-denial issuance and broader
lifecycle qualification remain separate work.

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
authority. The [hunter access owner](../../internal/pkg/hunter/packet_destination_access.go)
captures one startup enable target and supplies the generation-pinned connection
hooks. Only a fresh verified authority grant can clear that exact target before
native/capture activation; reconnect cannot renew it.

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
Loss-only progress requires a still-authorized transport. A verified signed-denial
callback cancels the payload pass before publishing its block. Permission for
payload-free progress does not authorize using a rejected channel.

## Offline administrative purge

After stopping and joining the runtime owner,
[`OpenForAdministration`](../../internal/pkg/packetspool/administration.go) opens
an existing initialized store with its original binding, protection and keys.
It does not provision storage or apply age expiry.
[`PurgeForIdentity`](../../internal/pkg/packetspool/purge.go) compares complete
identity, access state and assigned sequence frontier before mutation or storage
fault reporting. It commits a fresh `operator_block` generation and exact
`purged` loss coverage before deleting retained payload. Existing loss reasons
and confirmations, identity, sequence/ACK frontiers and retirement state remain
intact. An empty purge still fences delayed enable callbacks.

Preparation or publication failure leaves local admission closed. Uncertain
publication deletes no records; reopen resolves the complete old or new state.
A committed purge may report a later cleanup error without undoing its block or
loss coverage. Preserve the directory for retry rather than deleting metadata or
keys. A normal restart can authenticate and settle pending losses while blocked;
payload production requires separate explicit authenticated enable.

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
and a block arriving during pacing. Actual direct and relayed mTLS startup tests
exercise fresh enable and omitted-intent blocking. The
[purge/restart regression](../../internal/pkg/hunter/packet_purge_integration_test.go)
uses a real processor and signed loss receipt to settle purged custody while
native processing and capture remain dormant. These checks do not establish a
production signed-denial issuer or complete the broader lifecycle work.
