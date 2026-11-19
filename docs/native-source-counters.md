# Native source counter lifetime and saturation

A native `LocalSource` owns its cumulative capture, selected-product, byte,
batch, rejection and retirement counters from construction until that source is
retired. Its opaque `counter_epoch` is created before capture starts. Opening or
replacing a capture handle, changing capture policy or replacing a capture buffer
does not create a new collector lifetime. Constructing another source does.

Native source status and published packet-batch statistics use the same counter
snapshot implementation. Updates to the owned counters and publication of a
snapshot share a barrier. Related updates, such as forwarding a product and its
byte count, or refusing a queue publication and updating its compatibility
aggregate, cannot be observed halfway through. This does not promise one atomic
observation of every native capture operation or queue gauge.

Original backend records increment capture totals before reconstruction and
selection. Derived views, reconstructed products and batch publication do not
increment that total. Selected products retain the existing forwarding units;
these populations need not have equal counts. Queue lengths and capacities stay
instantaneous gauges for the currently installed buffer.

A bounded observer accumulates each capture buffer's regular drops, SIP drops
and SIP demotions. It samples the quiesced old buffer's final tail during
replacement, retains at most one observed buffer and never keeps a historical
generation map. Concurrent status and batch sampling cannot count that tail
again. SIP demotions remain separate from packet-loss totals.

Owned cumulative additions and compatibility sums saturate at the unsigned
64-bit maximum. An observed overflow, including saturation in an underlying
capture buffer, sets a sticky `counters_saturated` marker. A reported false means
no overflow has been detected in this lifetime; true makes scoped counts lower
bounds. A missing marker or empty epoch provides no such continuity guarantee.
Previously published batches keep their historical metadata when the source
subsequently saturates.

The virtual hunter projection reports native source metadata. Its existing
capture, analysis and queue loss formulas use saturating sums; overflow also
marks the source collector so later native status and batch snapshots retain the
warning. These formulas retain their existing units and overlap. They do not
establish a new loss taxonomy or a unique count of missing original records.

Event analysis, dispatch and upstream routing have independently owned counters.
Their lifetime and internal arithmetic are not made source-owned by the virtual
hunter projection; recreating an analysis runtime can still change those derived
stage views. Dispatcher counters and direct analysis-runtime counters saturate
within their own epochs. The virtual projection carries their overflow markers
into the native source even when the final loss sum itself does not overflow.
Analysis overflow is latched when it occurs so replacing the runtime before a
status read cannot hide it.

`eventanalysis.Stats.CounterEpoch` identifies one runtime object independently of
capture, detector and producer identities. Reset, EOF and Close preserve that
diagnostic epoch and its direct cumulative counters. `OwnedCountersSaturated`
covers direct observation, emission/refusal, reconstruction, TLS, DNS notice and
runtime-owned SSH cumulative fields. It excludes resource gauges and separately
owned retention budgets, DHCP/NTP, inventory and DNS trackers. Their resets,
arithmetic and units retain their existing contracts. The one-time
`OnCountersSaturated` callback runs under the runtime lock after its marker is
set; observers must be nonblocking and must not re-enter the runtime. Hunter and
processor observers only set atomic parent markers. Overflow in an observation
or emission counter does not create analysis loss or a packet drop.

This does not qualify every analysis or upstream counter update or create a
common transaction across those owners. Media attribution, TCP recovery,
detector and independent raw-delivery counters also retain their separate
scopes. Resource and queue gauges do not acquire cumulative semantics.

`GRPCSource` receipt statistics and foreign batch owners receive no invented
source epoch or known-false saturation value. Existing incoming batch metadata
continues to round-trip with its original optional-field availability.

Focused tests exercise exact-maximum versus overflow behavior, sticky aggregate
saturation, causal snapshots under concurrent updates, final buffer tails and
concurrent observation, native status/batch agreement, actual finite original
record counts and preservation of historical batch metadata. Independent stage
lifetime and arithmetic work remains outside that evidence.
