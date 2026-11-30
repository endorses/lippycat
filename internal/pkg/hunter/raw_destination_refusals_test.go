//go:build hunter || all

package hunter

import (
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
)

func TestRawDestinationDecisionKeepsStorageFaultsSeparate(t *testing.T) {
	blocked := destinationaccess.State{Mode: destinationaccess.Blocked}
	for _, tc := range []struct {
		name   string
		state  packetspool.Status
		denied bool
		want   packetProductionDecision
	}{
		{name: "enabled", want: packetProductionAllowed},
		{name: "saved block", state: packetspool.Status{DestinationAccess: blocked}, want: packetProductionDestinationRefused},
		{name: "pending block", state: packetspool.Status{DestinationAccessPending: true}, want: packetProductionDestinationRefused},
		{name: "local denial", denied: true, want: packetProductionDestinationRefused},
		{name: "closed store behind block", state: packetspool.Status{Closed: true, DestinationAccess: blocked}, want: packetProductionUnavailable},
		{name: "uncertain store after local denial", state: packetspool.Status{DurabilityUncertain: true}, denied: true, want: packetProductionUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := new(hunterPacketDestinationAccess)
			owner.denied.Store(tc.denied)
			h := &Hunter{packetDestinationAccess: owner}
			require.Equal(t, tc.want, h.packetDestinationStateDecision(tc.state))
			require.Equal(t, tc.want == packetProductionAllowed, h.packetDestinationStateAllowed(tc.state))
			require.NoError(t, h.terminalError(), "inspecting a state snapshot does not latch a fault")
		})
	}
}

func TestRawDestinationRefusalCountsAtEachGateBeforeAssignment(t *testing.T) {
	cfg := packetspool.Config{
		Directory: filepath.Join(t.TempDir(), "raw"), SourceID: "edge",
		DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private,
	}
	require.NoError(t, packetspool.Initialize(cfg))
	spool, err := packetspool.Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	h := &Hunter{packetSpool: spool, statsCollector: stats.New()}
	h.statsCollector.EnableRawDestinationRefusalCounters()
	require.NoError(t, h.retainPacketBatch(terminalFaultBatch()))
	require.Zero(t, h.statsCollector.ToProto(0).GetRawDestinationRefusedPacketProducts())
	require.True(t, h.packetDestinationProductionAllowed())
	require.NoError(t, spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	before := spool.Status()
	pending, err := spool.PendingLosses()
	require.NoError(t, err)
	require.NoError(t, h.retainPacketBatch(terminalFaultBatch()))
	require.EqualValues(t, 1, h.statsCollector.ToProto(0).GetRawDestinationRefusedPacketProducts())
	// Another product was already admitted when the block committed. Its
	// atomic spool refusal is a second disposition, with no sequence assigned.
	require.NoError(t, h.retainAdmittedPacketBatch(terminalFaultBatch()))
	got := h.statsCollector.ToProto(0)
	require.EqualValues(t, 2, got.GetRawDestinationRefusedPacketProducts())
	require.Zero(t, got.GetPacketsDropped())
	require.Zero(t, got.GetPacketsForwarded())
	after := spool.Status()
	require.Equal(t, before.LastSequence, after.LastSequence)
	require.Equal(t, before.Identity, after.Identity)
	require.Equal(t, before.PendingRecords, after.PendingRecords)
	afterLosses, err := spool.PendingLosses()
	require.NoError(t, err)
	require.Equal(t, pending, afterLosses)
	require.NoError(t, h.terminalError())
}
