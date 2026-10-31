//go:build hunter || all

package email

import (
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func provenanceBackingFixture(t *testing.T) capture.PacketInfo {
	t.Helper()
	info := originalIdentityFixture(t)
	stamp := mailStorePacket("stamp")
	capture.StampObservationScope(stamp.Packet, mailScope(t, "provenance-stamp"))
	item := stamp.Packet.Metadata().AncillaryData[0]
	unknown := &struct{ Value string }{"preserved referent"}
	backing := make([]any, 7)
	backing[0], backing[1], backing[2] = item, unknown, item
	info.Packet.Metadata().AncillaryData = backing[:3]
	info.Provenance = &offline.PacketProvenance{
		// Provenance paths have no new representability bound: the configured
		// retained-byte limits govern full preservation of these existing facts.
		SourcePath:  strings.Repeat("p", observationscope.MaxIdentifierBytes+1),
		SourceIndex: 17, PhysicalOrdinal: 23, LogicalSequence: 41, Derived: true,
		OriginalCapture:  gopacket.CaptureInfo{Length: 100, CaptureLength: 80, InterfaceIndex: 2, AncillaryData: backing[:2]},
		EffectiveCapture: gopacket.CaptureInfo{Length: 90, CaptureLength: 70, InterfaceIndex: 3, AncillaryData: backing[:1]},
	}
	return info
}

func TestMailOriginalProvenanceMetadataSizingAndCopies(t *testing.T) {
	info := provenanceBackingFixture(t)
	n, ok := mailOriginalMetadataSize(info)
	require.True(t, ok)
	stampBytes, ok := capture.AncillaryCaptureStampBytes(info.Packet.Metadata().AncillaryData[:1])
	require.True(t, ok)
	require.Positive(t, stampBytes)
	expected := uint64(unsafe.Sizeof(mailOwnedOriginal{})) + uint64(len(info.Interface)+len(info.SourcePath)+info.ObservationScope.RetainedTextBytes()) +
		uint64(unsafe.Sizeof(offline.PacketProvenance{})) + uint64(len(info.Provenance.SourcePath)) + 6*uint64(unsafe.Sizeof(any(nil))) + 4*stampBytes
	require.Equal(t, expected, n)
	require.Zero(t, testing.AllocsPerRun(100, func() { _, _ = mailOriginalMetadataSize(info) }))
	store := mailStore(t, MailBufferConfig{})
	session := store.Open(MailSessionKey{Flow: "provenance"}, time.Unix(10, 0))
	require.True(t, store.Buffer(session, info, time.Unix(10, 0)))
	owned := session.packets[0]
	require.Equal(t, info.Provenance, owned.Provenance)
	require.NotSame(t, info.Provenance, owned.Provenance)
	require.False(t, unsafe.StringData(info.Provenance.SourcePath) == unsafe.StringData(owned.Provenance.SourcePath))
	sourceArrays := [][]any{info.Packet.Metadata().AncillaryData, info.Provenance.OriginalCapture.AncillaryData, info.Provenance.EffectiveCapture.AncillaryData}
	ownedArrays := [][]any{owned.Packet.Metadata().AncillaryData, owned.Provenance.OriginalCapture.AncillaryData, owned.Provenance.EffectiveCapture.AncillaryData}
	for i, items := range ownedArrays {
		require.Equal(t, len(sourceArrays[i]), len(items))
		require.Equal(t, len(items), cap(items))
		require.NotSame(t, &sourceArrays[i][0], &items[0])
	}
	require.Same(t, sourceArrays[0][1], ownedArrays[0][1], "unknown referents preserve existing semantics")
	info.Provenance.SourceIndex = 99
	sourceArrays[0][0] = "changed"
	require.EqualValues(t, 17, owned.Provenance.SourceIndex)
	require.NotEqual(t, "changed", ownedArrays[0][0])
	require.Equal(t, n, mailOriginalMetadataBytes(owned.Packet))
	store.Close()
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
}

func TestMailOriginalProvenanceRefusedBeforeProviderAndClone(t *testing.T) {
	for _, aggregate := range []bool{false, true} {
		t.Run(map[bool]string{false: "session", true: "aggregate"}[aggregate], func(t *testing.T) {
			info := provenanceBackingFixture(t)
			n, ok := mailOriginalMetadataSize(info)
			require.True(t, ok)
			key := MailSessionKey{Flow: "provenance-refusal"}
			bound := mailSessionBytes(key) + uint64(len(info.Packet.Data())) + n - 1
			cfg := MailBufferConfig{}
			if aggregate {
				cfg.MaxBytes = bound
			} else {
				cfg.MaxSessionBytes = bound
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
			require.Equal(t, session.sessionBytes, store.Stats().RetainedMetadataBytes)
			store.Close()
			require.Zero(t, store.Stats().RetainedBytes)
		})
	}
}

func TestMailOriginalProvenanceLeaseOwnsMetadataUntilRelease(t *testing.T) {
	info := provenanceBackingFixture(t)
	n, ok := mailOriginalMetadataSize(info)
	require.True(t, ok)
	key := MailSessionKey{Flow: "provenance-lease"}
	bound := mailSessionBytes(key) + uint64(len(info.Packet.Data())+mailQueueBytes(t, 1)) + n
	// Exact admission leaves no room beyond the fully reserved original and
	// queue; provenance metadata does not consume the parser/proof budget.
	exact := mailStore(t, MailBufferConfig{MaxSessionBytes: bound, MaxBytes: bound, MaxContentBytes: mailQueueBytes(t, 1)})
	exactSession := exact.Open(key, time.Unix(10, 0))
	require.True(t, exact.Buffer(exactSession, info, time.Unix(10, 0)))
	require.Equal(t, bound, exact.Stats().RetainedBytes)
	require.Equal(t, mailQueueBytes(t, 1), exactSession.contentBytes)
	exact.Close()
	require.Zero(t, exact.Stats().RetainedBytes)
	store := mailStore(t, MailBufferConfig{MaxSessionBytes: bound + uint64(mailQueueBytes(t, 1)) + uint64(unsafe.Sizeof(MailBufferLease{})), MaxBytes: bound + uint64(mailQueueBytes(t, 1)) + uint64(unsafe.Sizeof(MailBufferLease{})), MaxContentBytes: 2*mailQueueBytes(t, 1) + int(unsafe.Sizeof(MailBufferLease{}))})
	session := store.Open(key, time.Unix(10, 0))
	require.True(t, store.Buffer(session, info, time.Unix(10, 0)))
	require.Equal(t, bound, store.Stats().RetainedBytes)
	lease := store.AcquireMatching(session, 0, func(capture.PacketInfo) bool { return true })
	require.NotNil(t, lease)
	require.Equal(t, n, lease.metadataBytes)
	store.End(session)
	require.GreaterOrEqual(t, store.Stats().RetainedMetadataBytes, n)
	require.Equal(t, info.Provenance, lease.Packets()[0].Provenance)
	lease.Release()
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
}

func TestMailOriginalProvenanceReservedDuringProviderAndAbort(t *testing.T) {
	info := provenanceBackingFixture(t)
	n, ok := mailOriginalMetadataSize(info)
	require.True(t, ok)
	store := mailStore(t, MailBufferConfig{})
	entered, release := make(chan struct{}), make(chan struct{})
	require.NoError(t, store.SetSelectionProvider(&admissionBudgetProvider{
		selectionTestProvider: selectionTestProvider{snapshot: func(capture.PacketInfo, int) (MailSelectionSnapshot, error) {
			t.Error("snapshot after closure")
			return nil, nil
		}},
		budget: func(capture.PacketInfo, int) (int, error) { close(entered); <-release; return 0, nil },
	}))
	session := store.Open(MailSessionKey{Flow: "provenance-blocked"}, time.Unix(10, 0))
	done := make(chan bool, 1)
	go func() { done <- store.Buffer(session, info, time.Unix(10, 0)) }()
	<-entered
	store.Close()
	require.Equal(t, session.sessionBytes+n, store.Stats().RetainedMetadataBytes)
	require.Equal(t, n+uint64(len(info.Packet.Data())), store.Stats().InFlightAdmissionBytes)
	close(release)
	require.False(t, <-done)
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
}

func TestMailOriginalProvenanceGraphTransferAndAbort(t *testing.T) {
	store, session := graphStoreForTest(t, MailBufferConfig{})
	info := provenanceBackingFixture(t)
	n, ok := mailOriginalMetadataSize(info)
	require.True(t, ok)
	require.True(t, store.Buffer(session, info, time.Unix(10, 0)))
	require.NoError(t, store.enableGraph(session))
	require.NoError(t, store.registerGraphQueued(session, func(capture.PacketInfo) (int, int64, int64, bool) { return 0, 0, 0, true }))
	lease, err := store.acquireGraphReady(session, true)
	require.NoError(t, err)
	require.NotNil(t, lease)
	require.Equal(t, n, lease.raw.metadataBytes)
	require.Zero(t, session.queuedMetadataBytes)
	require.Equal(t, info.Provenance, lease.raw.Packets()[0].Provenance)
	store.Abort(session, "provenance_abort")
	store.End(session)
	store.closeGraph(session)
	require.GreaterOrEqual(t, store.Stats().RetainedMetadataBytes, n)
	lease.Release()
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
}
