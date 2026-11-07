package capture

// DefaultInputPayloadBytes is the hunter/tap production-owner retained capture
// input payload budget. A zero standalone PacketBufferConfig preserves legacy
// unbounded-byte embedding behavior; this constant does not bound process RSS.
const DefaultInputPayloadBytes uint64 = 67108864
