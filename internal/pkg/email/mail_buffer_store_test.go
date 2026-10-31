//go:build hunter || all

package email

import (
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func mailStorePacket(data string) capture.PacketInfo {
	packet := gopacket.NewPacket([]byte(data), gopacket.LayerTypePayload, gopacket.NoCopy)
	packet.Metadata().Timestamp = time.Unix(10, 0)
	packet.Metadata().CaptureLength = len(data)
	packet.Metadata().Length = len(data) + 4
	return capture.PacketInfo{Packet: packet, Interface: "eth0"}
}
func mailStoreOriginalMetadataBytes(t *testing.T, count int) int {
	t.Helper()
	size, ok := mailOriginalMetadataSize(mailStorePacket("x"))
	require.True(t, ok)
	return count * int(size)
}
func mailStore(t *testing.T, cfg MailBufferConfig) *MailBufferStore {
	t.Helper()
	store, err := NewMailBufferStore(cfg)
	require.NoError(t, err)
	t.Cleanup(store.Clear)
	return store
}
func mailScope(t *testing.T, name string) observationscope.Scope {
	t.Helper()
	scope, err := observationscope.New(observationscope.Facts{InterfaceName: name, CaptureEpoch: "epoch"})
	require.NoError(t, err)
	return scope
}

func TestMailBufferConfigDefaultsAndValidation(t *testing.T) {
	cfg, err := (MailBufferConfig{}).Normalize()
	require.NoError(t, err)
	require.Equal(t, DefaultMailBufferConfig(), cfg)
	for _, bad := range []MailBufferConfig{{MaxSessions: -1}, {MaxPackets: -1}, {MaxSessionPackets: -1}, {MaxContentBytes: -1}, {IdleTimeout: -1}} {
		_, err := NewMailBufferStore(bad)
		require.Error(t, err)
	}
	custom := MailBufferConfig{MaxSessions: 2, MaxPackets: 3, MaxBytes: 9, MaxSessionPackets: 2, MaxSessionBytes: 5, MaxContentBytes: 8, IdleTimeout: time.Second}
	require.Equal(t, custom, mailStore(t, custom).Config())
}

func TestMailBufferScopeOwnerAndGenerationIsolation(t *testing.T) {
	a, b := mailStore(t, MailBufferConfig{}), mailStore(t, MailBufferConfig{})
	key := MailSessionKey{Scope: mailScope(t, "a"), Flow: "same", PolicyGeneration: 1}
	old := a.Open(key, time.Unix(100, 0))
	replacement := a.Open(key, time.Unix(100, 0))
	otherOwner := b.Open(key, time.Unix(100, 0))
	otherKey := key
	otherKey.Scope = mailScope(t, "b")
	otherScope := a.Open(otherKey, time.Unix(100, 0))
	otherKey = key
	otherKey.PolicyGeneration = 2
	otherPolicy := a.Open(otherKey, time.Unix(100, 0))
	require.NotEqual(t, old.ID(), replacement.ID())
	require.Equal(t, key, replacement.Key())
	require.Equal(t, old.ID(), otherOwner.ID())
	for _, session := range []*MailBufferSession{old, replacement, otherScope, otherPolicy} {
		require.True(t, a.Buffer(session, mailStorePacket("data"), time.Unix(100, 0)))
	}
	require.False(t, b.Buffer(old, mailStorePacket("foreign"), time.Unix(100, 0)))
	a.Abort(old, "old_generation")
	require.Equal(t, 3, a.Stats().TotalPackets)
	require.Zero(t, b.Stats().TotalPackets)
	lease := a.Acquire(replacement, 1)
	require.NotNil(t, lease)
	require.Equal(t, "data", string(lease.Packets()[0].Packet.Data()))
	lease.Release()
	a.End(old)
	require.Equal(t, 3, a.Stats().ActiveBuffers)
}

func TestMailBufferOwnsRawBytesAndCaptureMetadata(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	scope := mailScope(t, "capture0")
	session := store.Open(MailSessionKey{Scope: scope, Flow: "flow"}, time.Unix(100, 0))
	info := mailStorePacket("original!")
	info.ObservationScope = scope
	info.SourcePath = "capture.pcap"
	info.SourceSequence = 7
	capture.StampObservationScope(info.Packet, scope)
	capture.StampCapturePolicy(info.Packet, 9)
	// Seventeen ancillary entries and nine raw bytes expose append growth
	// headroom; retained copies must not pin capacity beyond their length.
	for range 14 {
		info.Packet.Metadata().AncillaryData = append(info.Packet.Metadata().AncillaryData, nil)
	}
	info.Packet.Metadata().AncillaryData = append(info.Packet.Metadata().AncillaryData, "original metadata")
	timestamp := info.Packet.Metadata().Timestamp
	require.True(t, store.Buffer(session, info, time.Unix(100, 0)))
	copy(info.Packet.Data(), "mutated!!")
	info.Packet.Metadata().Timestamp = time.Unix(999, 0)
	info.Packet.Metadata().AncillaryData[len(info.Packet.Metadata().AncillaryData)-1] = "changed metadata"
	lease := store.Acquire(session, 0)
	require.NotNil(t, lease)
	owned := lease.Packets()[0]
	require.Equal(t, "original!", string(owned.Packet.Data()))
	require.Equal(t, len(owned.Packet.Data()), cap(owned.Packet.Data()))
	require.Equal(t, len(owned.Packet.Metadata().AncillaryData), cap(owned.Packet.Metadata().AncillaryData))
	require.Equal(t, timestamp, owned.Packet.Metadata().Timestamp)
	require.Equal(t, 13, owned.Packet.Metadata().Length)
	require.Equal(t, "original metadata", owned.Packet.Metadata().AncillaryData[len(owned.Packet.Metadata().AncillaryData)-1])
	require.Equal(t, scope, capture.PacketObservationScope(owned.Packet))
	require.Equal(t, uint64(9), capture.CapturePolicyGeneration(owned.Packet))
	require.Equal(t, "capture.pcap", owned.SourcePath)
	require.Equal(t, uint64(7), owned.SourceSequence)
	lease.Release()
	require.Nil(t, lease.Packets())
	require.Equal(t, mailSessionBytes(session.Key()), store.Stats().RetainedBytes)
	store.End(session)
	require.Zero(t, store.Stats().RetainedBytes)
}

func TestMailBufferQuotaIncludesDetachedLeasesAndDoesNotEvictOthers(t *testing.T) {
	base := mailSessionBytes(MailSessionKey{Flow: "a"})
	store := mailStore(t, MailBufferConfig{MaxSessions: 2, MaxPackets: 3, MaxBytes: uint64(12+mailQueueBytes(t, 3)+mailLeaseBackingBytes(t, 2)+mailStoreOriginalMetadataBytes(t, 3)) + 2*base, MaxSessionPackets: 2, MaxSessionBytes: uint64(8+mailQueueBytes(t, 2)+mailLeaseBackingBytes(t, 2)+mailStoreOriginalMetadataBytes(t, 2)) + base})
	now := time.Unix(100, 0)
	a := store.Open(MailSessionKey{Flow: "a"}, now)
	b := store.Open(MailSessionKey{Flow: "b"}, now)
	require.True(t, store.WorkerStart(a))
	require.True(t, store.Buffer(a, mailStorePacket("1234"), now))
	require.True(t, store.Buffer(a, mailStorePacket("5678"), now))
	require.True(t, store.Buffer(b, mailStorePacket("abcd"), now))
	require.Nil(t, store.Open(MailSessionKey{Flow: "refused"}, now))
	require.Equal(t, 3, store.Stats().TotalPackets)
	lease := store.Acquire(a, 4)
	require.NotNil(t, lease)
	require.Equal(t, 2, store.Stats().InFlightPackets)
	require.Equal(t, uint64(8+mailStoreOriginalMetadataBytes(t, 2)), store.Stats().InFlightBytes)
	require.False(t, store.Buffer(b, mailStorePacket("efgh"), now))
	require.Equal(t, 2, store.Stats().TotalPackets)
	require.EqualValues(t, uint64(8+mailLeaseBackingBytes(t, 2)+mailStoreOriginalMetadataBytes(t, 2))+2*base, store.Stats().RetainedBytes)
	require.Equal(t, uint64(2), store.Stats().LostPackets)
	store.End(b)
	require.Equal(t, 1, store.Stats().ActiveBuffers)
	require.False(t, store.Buffer(a, mailStorePacket("x"), now))
	require.Equal(t, "1234", string(lease.Packets()[0].Packet.Data()))
	store.End(a)
	require.Equal(t, 1, store.Stats().ActiveBuffers)
	lease.Release()
	lease.Release()
	require.Zero(t, store.Stats().TotalPackets)
	require.Equal(t, 1, store.Stats().ActiveBuffers)
	store.WorkerDone(a)
	require.Zero(t, store.Stats().ActiveBuffers)
}

func TestMailBufferByteLimitsBeforeAllocationAndMetadataLeaseBounds(t *testing.T) {
	base := mailSessionBytes(MailSessionKey{Flow: "f"})
	for _, cfg := range []MailBufferConfig{{MaxBytes: 3 + base}, {MaxSessionBytes: 3 + base}} {
		store := mailStore(t, cfg)
		session := store.Open(MailSessionKey{Flow: "f"}, time.Unix(100, 0))
		require.False(t, store.Buffer(session, mailStorePacket("four"), time.Unix(100, 0)))
		require.Equal(t, base, store.Stats().RetainedBytes)
		require.Equal(t, uint64(1), store.Stats().LostPackets)
	}
	store := mailStore(t, MailBufferConfig{MaxContentBytes: 5 + mailLeaseBackingBytes(t, 1) + mailQueueBytes(t, 1)})
	session := store.Open(MailSessionKey{Flow: "f"}, time.Unix(100, 0))
	require.True(t, store.Buffer(session, mailStorePacket("first"), time.Unix(100, 0)))
	lease := store.Acquire(session, 3)
	require.NotNil(t, lease)
	require.True(t, store.Buffer(session, mailStorePacket("second"), time.Unix(100, 0)))
	require.Nil(t, store.Acquire(session, 3))
	require.Equal(t, uint64(3), store.Stats().InFlightContentBytes)
	require.Equal(t, 1, store.Stats().TotalPackets)
	store.End(session)
	lease.Release()
	require.Zero(t, store.Stats().ActiveBuffers)
	require.Nil(t, store.Open(MailSessionKey{Flow: strings.Repeat("x", store.Config().MaxContentBytes+1)}, time.Unix(100, 0)))
}

func TestMailBufferEOFDrainAndNormalDiscard(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	session := store.Open(MailSessionKey{Flow: "f"}, time.Unix(100, 0))
	require.True(t, store.WorkerStart(session))
	require.True(t, store.Buffer(session, mailStorePacket("queued"), time.Unix(100, 0)))
	store.End(session)
	require.Equal(t, 1, store.Stats().ActiveBuffers)
	require.False(t, store.WorkerStart(session))
	lease := store.Acquire(session, 0)
	require.NotNil(t, lease)
	store.WorkerDone(session)
	require.Equal(t, 1, store.Stats().ActiveBuffers)
	lease.Release()
	require.Zero(t, store.Stats().ActiveBuffers)
	session = store.Open(MailSessionKey{Flow: "new"}, time.Unix(100, 0))
	require.True(t, store.Buffer(session, mailStorePacket("discard"), time.Unix(100, 0)))
	store.Discard(session)
	require.Equal(t, 1, store.Stats().ActiveBuffers)
	require.Zero(t, store.Stats().TotalPackets)
	require.Zero(t, store.Stats().LostPackets)
	require.True(t, store.Buffer(session, mailStorePacket("again"), time.Unix(100, 0)))
	store.End(session)
	require.Zero(t, store.Stats().ActiveBuffers)
	require.Equal(t, uint64(2), store.Stats().DiscardedPackets)
}

func TestMailBufferExpiryIsInclusiveAndFailureCannotRefresh(t *testing.T) {
	now := time.Unix(100, 0)
	store := mailStore(t, MailBufferConfig{IdleTimeout: time.Second})
	session := store.Open(MailSessionKey{Flow: "f"}, now)
	require.True(t, store.WorkerStart(session))
	require.True(t, store.Buffer(session, mailStorePacket("a"), now))
	store.Expire(now.Add(time.Second))
	require.Equal(t, uint64(1), store.Stats().ExpiredSessions)
	require.Equal(t, 1, store.Stats().ActiveBuffers)
	require.False(t, store.Buffer(session, mailStorePacket("late"), now))
	require.Nil(t, store.Acquire(session, 0))
	store.Expire(now.Add(2 * time.Second))
	require.Equal(t, uint64(1), store.Stats().ExpiredSessions)
	store.WorkerDone(session)
	require.Zero(t, store.Stats().ActiveBuffers)
	replacement := store.Open(MailSessionKey{Flow: "f"}, now)
	require.NotNil(t, replacement)
	require.Equal(t, now.Add(2*time.Second), replacement.last, "backward input cannot revive an earlier expiry clock")
}

func TestMailBufferAbortHooksAndLossCallbacksAreOutsideLock(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	now := time.Unix(100, 0)
	session := store.Open(MailSessionKey{Flow: "f"}, now)
	var reasons []string
	var packets uint64
	store.SetLossHandler(func(reason string, count uint64) {
		_ = store.Stats()
		reasons = append(reasons, reason)
		packets += count
	})
	hooks := 0
	store.SetAbortHandler(session, func(reason string) {
		_ = store.Stats()
		hooks++
		require.Equal(t, "fault", reason)
		store.Abort(session, "repeat")
	})
	require.True(t, store.Buffer(session, mailStorePacket("data"), now))
	store.Abort(session, "fault")
	store.Abort(session, "again")
	require.Equal(t, 1, hooks)
	require.Equal(t, uint64(1), packets)
	require.Equal(t, []string{"fault"}, reasons)
	late := store.Open(MailSessionKey{Flow: "late"}, now)
	store.Abort(late, "late_fault")
	store.SetAbortHandler(late, func(reason string) { _ = store.Stats(); require.Equal(t, "late_fault", reason); hooks++ })
	require.Equal(t, 2, hooks)
	store.Reject("incoming", 2)
	require.Equal(t, uint64(3), store.Stats().LostPackets)
}

func TestMailBufferConcurrentCloseAndLeaseReleaseKeepChargesUntilRelease(t *testing.T) {
	for i := 0; i < 32; i++ {
		store := mailStore(t, MailBufferConfig{})
		session := store.Open(MailSessionKey{Flow: "f"}, time.Unix(100, 0))
		require.True(t, store.WorkerStart(session))
		require.True(t, store.Buffer(session, mailStorePacket("data"), time.Unix(100, 0)))
		lease := store.Acquire(session, 3)
		require.NotNil(t, lease)
		store.Clear()
		require.Equal(t, 1, store.Stats().ActiveBuffers)
		require.EqualValues(t, uint64(4+mailLeaseBackingBytes(t, 1)+mailStoreOriginalMetadataBytes(t, 1))+mailSessionBytes(session.Key()), store.Stats().RetainedBytes)
		var wg sync.WaitGroup
		for _, fn := range []func(){store.Clear, func() { store.End(session) }, func() { store.WorkerDone(session) }, lease.Release, lease.Release} {
			wg.Add(1)
			go func(fn func()) { defer wg.Done(); fn() }(fn)
		}
		wg.Wait()
		stats := store.Stats()
		require.Zero(t, stats.ActiveBuffers)
		require.Zero(t, stats.TotalPackets)
		require.Zero(t, stats.InFlightPackets)
		require.Zero(t, stats.RetainedBytes)
		require.Zero(t, stats.InFlightContentBytes)
	}
}

func TestMailBufferSessionTokenRepresentability(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	store.nextID = math.MaxUint64 - 1
	last := store.Open(MailSessionKey{Flow: "last"}, time.Unix(100, 0))
	require.NotNil(t, last)
	require.Equal(t, uint64(math.MaxUint64), last.ID())
	require.Nil(t, store.Open(MailSessionKey{Flow: "overflow"}, time.Unix(100, 0)))
	require.Equal(t, 1, store.Stats().ActiveBuffers)
}

func TestMailBufferExpiryKeepsDetachedLeaseAndWorkerReservations(t *testing.T) {
	now := time.Unix(100, 0)
	store := mailStore(t, MailBufferConfig{MaxSessions: 1, IdleTimeout: time.Second})
	session := store.Open(MailSessionKey{Flow: "f"}, now)
	require.True(t, store.WorkerStart(session))
	require.True(t, store.Buffer(session, mailStorePacket("data"), now))
	lease := store.Acquire(session, 2)
	require.NotNil(t, lease)
	store.Expire(now.Add(time.Second))
	require.Equal(t, 1, store.Stats().ActiveBuffers)
	require.Equal(t, 1, store.Stats().TotalPackets)
	require.EqualValues(t, uint64(4+mailLeaseBackingBytes(t, 1)+mailStoreOriginalMetadataBytes(t, 1))+mailSessionBytes(session.Key()), store.Stats().RetainedBytes)
	require.Nil(t, store.Open(MailSessionKey{Flow: "new"}, now.Add(time.Second)))
	require.Equal(t, "data", string(lease.Packets()[0].Packet.Data()))
	store.WorkerDone(session)
	require.Equal(t, 1, store.Stats().ActiveBuffers)
	lease.Release()
	require.Zero(t, store.Stats().ActiveBuffers)
	require.NotNil(t, store.Open(MailSessionKey{Flow: "new"}, now.Add(time.Second)))
}

func TestMailBufferExactlyConfiguredCapacityAndSingleOverflowReport(t *testing.T) {
	base := mailSessionBytes(MailSessionKey{Flow: "f"})
	store := mailStore(t, MailBufferConfig{MaxPackets: 1, MaxBytes: uint64(4+mailQueueBytes(t, 1)+mailStoreOriginalMetadataBytes(t, 1)) + base, MaxSessionPackets: 1, MaxSessionBytes: uint64(4+mailQueueBytes(t, 1)+mailStoreOriginalMetadataBytes(t, 1)) + base})
	session := store.Open(MailSessionKey{Flow: "f"}, time.Unix(100, 0))
	require.True(t, store.Buffer(session, mailStorePacket("four"), time.Unix(100, 0)))
	calls := 0
	var lost uint64
	store.SetLossHandler(func(reason string, count uint64) { calls++; lost += count; require.Equal(t, "packet_limit", reason) })
	require.False(t, store.Buffer(session, mailStorePacket("x"), time.Unix(100, 0)))
	require.Equal(t, 1, calls)
	require.Equal(t, uint64(2), lost)
	require.Equal(t, uint64(2), store.Stats().LostPackets)
	require.Equal(t, uint64(1), store.Stats().AbortedSessions)
	require.Equal(t, base, store.Stats().RetainedBytes)
	store.End(session)
	require.Zero(t, store.Stats().RetainedBytes)
}
