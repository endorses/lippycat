//go:build processor || tap || all

package processor

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/packetdedup"
	"github.com/stretchr/testify/require"
)

func TestDuplicateStatusDoesNotRetirePendingOwnership(t *testing.T) {
	at := time.Unix(100, 0)
	detector, err := packetdedup.New(packetdedup.Config{Window: time.Second, MaxEntries: 10, MaxBytes: 1 << 20, Clock: func() time.Time { return at }})
	require.NoError(t, err)
	p := &Processor{packetDuplicates: detector}
	packet := nativeTimeDNSBatch(t, at, false, "source").Envelopes[0]
	decision, claim := detector.Begin(packetdedup.Observation{Consumer: "li", Domain: "shared", Flow: "flow", Source: "source", CapturedAt: at, Packet: packet.Data, LinkType: packet.LinkType})
	require.Equal(t, packetdedup.Accept, decision)
	at = at.Add(time.Second)
	before := detector.Stats()
	status := p.packetDuplicateStatusProto()
	require.NotZero(t, status.CounterEpoch)
	require.Equal(t, before.CounterEpoch, status.CounterEpoch)
	require.NotNil(t, status.CountersSaturated)
	require.False(t, status.GetCountersSaturated())
	require.EqualValues(t, 1, status.Claims)
	require.EqualValues(t, 1, status.Entries)
	require.Zero(t, status.Expired)
	require.Equal(t, before, detector.Stats(), "status observes allocated ownership without expiring it")
	select {
	case <-claim.Done():
		t.Fatal("status retired a pending claim")
	default:
	}
	detector.Sweep()
	status = p.packetDuplicateStatusProto()
	require.Equal(t, before.CounterEpoch, status.CounterEpoch)
	require.EqualValues(t, 1, status.Expired)
	require.EqualValues(t, 1, status.ExpiredPending)
	require.Zero(t, status.Entries)
	require.Zero(t, status.Bytes)
	require.Nil(t, (&Processor{}).packetDuplicateStatusProto())
}
