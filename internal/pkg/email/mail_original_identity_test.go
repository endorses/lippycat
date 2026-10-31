//go:build hunter || all

package email

import (
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func originalIdentityFixture(t *testing.T) capture.PacketInfo {
	t.Helper()
	info := mailStorePacket("original")
	info.Interface = strings.Clone("capture-interface")
	info.SourcePath = strings.Clone("/capture/input.pcap")
	info.ObservationScope = mailScope(t, "source-interface")
	return info
}

func TestMailOriginalIdentitySizingAndDetachedFacts(t *testing.T) {
	info := originalIdentityFixture(t)
	identity, ok := mailOriginalMetadataSize(info)
	require.True(t, ok)
	require.EqualValues(t, unsafe.Sizeof(mailOwnedOriginal{})+uintptr(len(info.Packet.Metadata().AncillaryData))*unsafe.Sizeof(any(nil))+uintptr(len(info.Interface)+len(info.SourcePath)+info.ObservationScope.RetainedTextBytes()), identity)
	require.Zero(t, testing.AllocsPerRun(100, func() { _, _ = mailOriginalMetadataSize(info) }))
	store := mailStore(t, MailBufferConfig{})
	session := store.Open(MailSessionKey{Flow: "original"}, time.Unix(10, 0))
	require.True(t, store.Buffer(session, info, time.Unix(10, 0)))
	owned := session.packets[0]
	require.IsType(t, &mailOwnedOriginal{}, owned.Packet)
	require.NotSame(t, info.Packet, owned.Packet)
	require.False(t, unsafe.StringData(info.Interface) == unsafe.StringData(owned.Interface))
	require.False(t, unsafe.StringData(info.SourcePath) == unsafe.StringData(owned.SourcePath))
	require.Equal(t, info.ObservationScope, owned.ObservationScope)
	require.Equal(t, info.LinkType, owned.LinkType)
	require.Equal(t, *info.Packet.Metadata(), *owned.Packet.Metadata())
	require.Equal(t, identity, mailOriginalMetadataBytes(owned.Packet))
	require.EqualValues(t, len(info.Packet.Data())+int(identity), mailOriginalBytes(owned.Packet))
	info.Packet.Data()[0] = '!'
	require.Equal(t, "original", string(owned.Packet.Data()))
	store.End(session)
	require.Zero(t, store.Stats().RetainedBytes)
}

func TestMailOriginalIdentityPrecedesProviderAndQueueAllocation(t *testing.T) {
	for _, kind := range []string{"session", "aggregate", "interface", "path"} {
		t.Run(kind, func(t *testing.T) {
			info := originalIdentityFixture(t)
			identity, ok := mailOriginalMetadataSize(info)
			require.True(t, ok)
			key := MailSessionKey{Flow: "preflight"}
			cfg := MailBufferConfig{}
			switch kind {
			case "session":
				cfg.MaxSessionBytes = mailSessionBytes(key) + uint64(len(info.Packet.Data())) + identity - 1
			case "aggregate":
				cfg.MaxBytes = mailSessionBytes(key) + uint64(len(info.Packet.Data())) + identity - 1
			case "interface":
				info.Interface = strings.Repeat("i", observationscope.MaxIdentifierBytes+1)
			case "path":
				info.SourcePath = strings.Repeat("p", observationscope.MaxIdentifierBytes+1)
			}
			store := mailStore(t, cfg)
			budgets, snapshots := 0, 0
			require.NoError(t, store.SetSelectionProvider(&admissionBudgetProvider{
				selectionTestProvider: selectionTestProvider{snapshot: func(capture.PacketInfo, int) (MailSelectionSnapshot, error) { snapshots++; return nil, nil }},
				budget:                func(capture.PacketInfo, int) (int, error) { budgets++; return 0, nil },
			}))
			session := store.Open(key, time.Unix(10, 0))
			require.NotNil(t, session)
			require.False(t, store.Buffer(session, info, time.Unix(10, 0)))
			require.Zero(t, budgets)
			require.Zero(t, snapshots)
			require.Nil(t, session.packets)
			require.Zero(t, session.queueBackingBytes)
			require.Zero(t, store.Stats().InFlightAdmissionBytes)
			store.End(session)
			require.Zero(t, store.Stats().RetainedBytes)
		})
	}
}

func TestMailOriginalIdentityExactAdmissionOutsideContent(t *testing.T) {
	info := originalIdentityFixture(t)
	identity, ok := mailOriginalMetadataSize(info)
	require.True(t, ok)
	key := MailSessionKey{Flow: "exact"}
	queue := mailQueueBytes(t, 1)
	bound := mailSessionBytes(key) + identity + uint64(len(info.Packet.Data())+queue)
	store := mailStore(t, MailBufferConfig{MaxSessionBytes: bound, MaxBytes: bound, MaxContentBytes: queue})
	session := store.Open(key, time.Unix(10, 0))
	require.True(t, store.Buffer(session, info, time.Unix(10, 0)))
	require.Equal(t, bound, store.Stats().RetainedBytes)
	require.Equal(t, mailSessionBytes(key)+identity+uint64(queue), store.Stats().RetainedMetadataBytes)
	require.Equal(t, queue, session.contentBytes)
	store.End(session)
	require.Zero(t, store.Stats().RetainedBytes)
}

func TestMailOriginalIdentityMixedDiscardAndDetachedLease(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	session := store.Open(MailSessionKey{Flow: "mixed"}, time.Unix(10, 0))
	first := originalIdentityFixture(t)
	first.SourceSequence = 1
	second := mailStorePacket("second, different length")
	second.SourceSequence = 2
	third := mailStorePacket("third")
	third.SourceSequence = 3
	third.SourcePath = "/another/input.pcap"
	for _, info := range []capture.PacketInfo{first, second, third} {
		require.True(t, store.Buffer(session, info, time.Unix(10, 0)))
	}
	before := store.Stats()
	removedBytes := mailOriginalBytes(session.packets[1].Packet)
	removedIdentity := mailOriginalMetadataBytes(session.packets[1].Packet)
	store.DiscardMatching(session, func(info capture.PacketInfo) bool { return info.SourceSequence == 2 })
	require.Equal(t, before.RetainedBytes-removedBytes, store.Stats().RetainedBytes)
	require.Equal(t, before.RetainedMetadataBytes-removedIdentity, store.Stats().RetainedMetadataBytes)
	lease := store.AcquireMatching(session, 0, func(info capture.PacketInfo) bool { return info.SourceSequence == 1 })
	require.NotNil(t, lease)
	require.Equal(t, mailOriginalMetadataBytes(lease.Packets()[0].Packet), lease.metadataBytes)
	require.Equal(t, mailOriginalBytes(lease.Packets()[0].Packet), lease.bytes)
	store.Abort(session, "identity_abort")
	store.End(session)
	require.Equal(t, lease.bytes, store.Stats().InFlightBytes)
	require.Equal(t, session.sessionBytes+lease.metadataBytes+uint64(lease.backingBytes+session.failedReasonBytes), store.Stats().RetainedMetadataBytes)
	lease.Release()
	lease.Release()
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
	require.Zero(t, store.Stats().ActiveBuffers)
}

func TestMailOriginalIdentityGraphTransferSurvivesAbort(t *testing.T) {
	store, session := graphStoreForTest(t, MailBufferConfig{})
	info := originalIdentityFixture(t)
	require.True(t, store.Buffer(session, info, time.Unix(10, 0)))
	identity := mailOriginalMetadataBytes(session.packets[0].Packet)
	require.NoError(t, store.enableGraph(session))
	require.NoError(t, store.registerGraphQueued(session, func(capture.PacketInfo) (int, int64, int64, bool) { return 0, 0, 0, true }))
	lease, err := store.acquireGraphReady(session, true)
	require.NoError(t, err)
	require.NotNil(t, lease)
	require.Equal(t, identity, lease.raw.metadataBytes)
	require.Zero(t, session.queuedMetadataBytes)
	store.Abort(session, "graph_identity_abort")
	store.End(session)
	store.closeGraph(session)
	require.GreaterOrEqual(t, store.Stats().RetainedMetadataBytes, identity+session.sessionBytes)
	lease.Release()
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
}

func TestMailOriginalIdentityAdmissionRemainsDuringBlockedBudget(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	info := originalIdentityFixture(t)
	identity, ok := mailOriginalMetadataSize(info)
	require.True(t, ok)
	entered, release := make(chan struct{}), make(chan struct{})
	require.NoError(t, store.SetSelectionProvider(&admissionBudgetProvider{
		selectionTestProvider: selectionTestProvider{snapshot: func(capture.PacketInfo, int) (MailSelectionSnapshot, error) {
			t.Error("snapshot after terminal")
			return nil, nil
		}},
		budget: func(capture.PacketInfo, int) (int, error) { close(entered); <-release; return 0, nil },
	}))
	session := store.Open(MailSessionKey{Flow: "blocked"}, time.Unix(10, 0))
	done := make(chan bool, 1)
	go func() { done <- store.Buffer(session, info, time.Unix(10, 0)) }()
	<-entered
	store.Close()
	require.Equal(t, session.sessionBytes+identity, store.Stats().RetainedMetadataBytes)
	require.Equal(t, session.sessionBytes+identity+uint64(len(info.Packet.Data())), store.Stats().RetainedBytes)
	require.Equal(t, identity+uint64(len(info.Packet.Data())), store.Stats().InFlightAdmissionBytes)
	close(release)
	require.False(t, <-done)
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
	require.Zero(t, store.Stats().InFlightAdmissionBytes)
}

func TestMailOriginalIdentityChargesBothScopeCarriers(t *testing.T) {
	for _, kind := range []string{"stamped_only", "different", "equal"} {
		t.Run(kind, func(t *testing.T) {
			info := mailStorePacket("scope carriers")
			stamped := mailScope(t, "stamped-source")
			capture.StampObservationScope(info.Packet, stamped)
			switch kind {
			case "different":
				info.ObservationScope = mailScope(t, "other-source")
			case "equal":
				info.ObservationScope = mailScope(t, "stamped-source")
			}
			identity, ok := mailOriginalMetadataSize(info)
			require.True(t, ok)
			stampBytes, ok := capture.AncillaryCaptureStampBytes(info.Packet.Metadata().AncillaryData)
			require.True(t, ok)
			require.EqualValues(t, uint64(unsafe.Sizeof(mailOwnedOriginal{}))+uint64(len(info.Packet.Metadata().AncillaryData))*uint64(unsafe.Sizeof(any(nil)))+uint64(len(info.Interface)+info.ObservationScope.RetainedTextBytes())+stampBytes, identity)
			require.Zero(t, testing.AllocsPerRun(100, func() { _, _ = mailOriginalMetadataSize(info) }))
			key := MailSessionKey{Flow: "carriers"}
			bound := mailSessionBytes(key) + identity + uint64(len(info.Packet.Data())+mailQueueBytes(t, 1))
			store := mailStore(t, MailBufferConfig{MaxBytes: bound, MaxSessionBytes: bound})
			session := store.Open(key, time.Unix(10, 0))
			require.True(t, store.Buffer(session, info, time.Unix(10, 0)))
			require.Equal(t, bound, store.Stats().RetainedBytes)
			require.Equal(t, stamped, capture.PacketObservationScope(session.packets[0].Packet))
			store.Close()
			require.Zero(t, store.Stats().RetainedMetadataBytes)
		})
	}
}

// The source is consulted once for preflight, then while clone construction is
// running under store.mu. Observe the ledger at that construction boundary.
type mailCloneChargeProbe struct {
	gopacket.Packet
	dataCalls int
	observe   func()
}

func (p *mailCloneChargeProbe) Data() []byte {
	p.dataCalls++
	if p.dataCalls > 1 {
		p.observe()
	}
	return p.Packet.Data()
}

func TestMailOriginalIdentityReservationRemainsThroughClone(t *testing.T) {
	store := mailStore(t, MailBufferConfig{})
	session := store.Open(MailSessionKey{Flow: "clone"}, time.Unix(10, 0))
	info := originalIdentityFixture(t)
	rawBytes := uint64(len(info.Packet.Data()))
	identity, ok := mailOriginalMetadataSize(info)
	require.True(t, ok)
	expected := session.sessionBytes + rawBytes + identity + uint64(mailQueueBytes(t, 1))
	observed := 0
	probe := &mailCloneChargeProbe{Packet: info.Packet, observe: func() {
		// Called synchronously under the store mutex; taking Stats here would
		// recurse. No other goroutine mutates this store in this fixture.
		observed++
		require.Equal(t, 1, session.admissions)
		require.Equal(t, 1, store.stats.InFlightAdmissionPackets)
		require.Equal(t, rawBytes+identity, store.stats.InFlightAdmissionBytes)
		require.Equal(t, expected, store.stats.RetainedBytes)
		require.Equal(t, expected, session.heldBytes)
	}}
	info.Packet = probe
	require.True(t, store.Buffer(session, info, time.Unix(10, 0)))
	require.Positive(t, observed, "the clone must consult privately copied source data")
	require.Zero(t, session.admissions)
	require.Zero(t, store.stats.InFlightAdmissionBytes)
	require.Equal(t, expected, store.Stats().RetainedBytes)
	store.End(session)
	require.Zero(t, store.Stats().RetainedBytes)
}
