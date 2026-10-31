//go:build hunter || all

package email

import (
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/stretchr/testify/require"
)

func radiusBackingFixture(t *testing.T) capture.PacketInfo {
	t.Helper()
	info := originalIdentityFixture(t)
	data := make([]byte, 3, 100)
	copy(data, []byte{1, 2, 3})
	scope := radius.CaptureScope{OriginNodeID: "origin", SourceID: "source", OperatorScope: "operator", ProfileRevision: "revision"}
	ref := radius.AttributionReference{CriterionGroupID: "group", TaskID: "task", TaskGeneration: 5, Scope: scope, Criteria: []radius.CriterionReference{{TargetKind: "kind", FilterID: "filter", FilterRevision: 7, Value: data}}}
	info.RADIUS = &radius.Observation{
		Packet: data, Scope: scope,
		Message: &radius.Message{Code: 4, Identifier: 7, Raw: data, Attributes: []radius.Attribute{{Type: 1, Raw: data, Value: data, VendorAttributes: []radius.VendorAttribute{{Type: 2, Raw: data, Value: data}}}}},
		NAS:     radius.NASIdentity{Identifiers: [][]byte{data}, PortIDs: [][]byte{data}, AgentCircuitIDs: [][]byte{data}},
		Direct:  []radius.AttributionReference{ref}, Inherited: []radius.AttributionReference{ref},
	}
	return info
}

func TestMailOriginalRADIUSMetadataSizingAndCopies(t *testing.T) {
	info := radiusBackingFixture(t)
	n, ok := mailOriginalMetadataSize(info)
	require.True(t, ok)
	radiusBytes, ok := info.RADIUS.RetainedCloneSize()
	require.True(t, ok)
	without := info
	without.RADIUS = nil
	base, ok := mailOriginalMetadataSize(without)
	require.True(t, ok)
	require.Equal(t, base+radiusBytes, n)
	require.Zero(t, testing.AllocsPerRun(100, func() { _, _ = mailOriginalMetadataSize(info) }))
	store := mailStore(t, MailBufferConfig{})
	session := store.Open(MailSessionKey{Flow: "radius"}, time.Unix(10, 0))
	require.True(t, store.Buffer(session, info, time.Unix(10, 0)))
	owned := session.packets[0]
	require.Equal(t, info.RADIUS, owned.RADIUS)
	require.NotSame(t, info.RADIUS, owned.RADIUS)
	require.NotSame(t, info.RADIUS.Message, owned.RADIUS.Message)
	require.NotSame(t, &info.RADIUS.Packet[0], &owned.RADIUS.Packet[0])
	require.Equal(t, len(owned.RADIUS.Packet), cap(owned.RADIUS.Packet))
	require.False(t, unsafe.StringData(info.RADIUS.Scope.SourceID) == unsafe.StringData(owned.RADIUS.Scope.SourceID))
	info.RADIUS.Packet[0] = 99 // Every source byte field deliberately aliases it.
	info.RADIUS.Message.Code = 99
	info.RADIUS.Direct[0].TaskID = "changed"
	require.EqualValues(t, 1, owned.RADIUS.Packet[0])
	require.EqualValues(t, 1, owned.RADIUS.Message.Attributes[0].VendorAttributes[0].Value[0])
	require.EqualValues(t, 1, owned.RADIUS.NAS.Identifiers[0][0])
	require.EqualValues(t, 1, owned.RADIUS.Inherited[0].Criteria[0].Value[0])
	require.EqualValues(t, 4, owned.RADIUS.Message.Code)
	require.Equal(t, "task", owned.RADIUS.Direct[0].TaskID)
	require.Equal(t, n, mailOriginalMetadataBytes(owned.Packet))
	store.Close()
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
}

func TestMailOriginalRADIUSRefusedBeforeProviderAndClone(t *testing.T) {
	for _, aggregate := range []bool{false, true} {
		t.Run(map[bool]string{false: "session", true: "aggregate"}[aggregate], func(t *testing.T) {
			info := radiusBackingFixture(t)
			n, ok := mailOriginalMetadataSize(info)
			require.True(t, ok)
			key := MailSessionKey{Flow: "radius-refusal"}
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

func TestMailOriginalRADIUSLeaseOwnsMetadataUntilRelease(t *testing.T) {
	info := radiusBackingFixture(t)
	n, ok := mailOriginalMetadataSize(info)
	require.True(t, ok)
	key := MailSessionKey{Flow: "radius-lease"}
	bound := mailSessionBytes(key) + uint64(len(info.Packet.Data())+mailQueueBytes(t, 1)) + n
	// Exact admission leaves no room beyond the fully reserved original and
	// queue; RADIUS metadata does not consume the parser/proof budget.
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
	require.Equal(t, info.RADIUS, lease.Packets()[0].RADIUS)
	lease.Release()
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
}

func TestMailOriginalRADIUSReservedDuringProviderAndAbort(t *testing.T) {
	info := radiusBackingFixture(t)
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
	session := store.Open(MailSessionKey{Flow: "radius-blocked"}, time.Unix(10, 0))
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

func TestMailOriginalRADIUSGraphTransferAndAbort(t *testing.T) {
	store, session := graphStoreForTest(t, MailBufferConfig{})
	info := radiusBackingFixture(t)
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
	require.Equal(t, info.RADIUS, lease.raw.Packets()[0].RADIUS)
	store.Abort(session, "radius_abort")
	store.End(session)
	store.closeGraph(session)
	require.GreaterOrEqual(t, store.Stats().RetainedMetadataBytes, n)
	lease.Release()
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
}
