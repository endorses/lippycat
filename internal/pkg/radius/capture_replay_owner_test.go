package radius

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestCaptureReplayOwnerReservationPrecedesIngressAllocation(t *testing.T) {
	p, err := NewCaptureProcessorWithConfig(CaptureScope{}, CorrelatorConfig{CandidateBytes: 1 << 20, TotalBytes: 2 << 20}, 19120, 19121)
	require.NoError(t, err)
	defer p.Close()
	original := p.newIngress
	calls := 0
	p.newIngress = func(scope CaptureScope, ports ...uint16) (*Ingress, error) {
		calls++
		require.Positive(t, p.correlator.Stats().RetainedBytes)
		require.Equal(t, []uint16{19120, 19121}, ports)
		return original(scope, ports...)
	}
	_, err = p.AcquireReplayOwner(strings.Repeat("x", 2<<20))
	require.Error(t, err)
	require.Zero(t, calls)
	require.Zero(t, p.correlator.Stats().RetainedBytes)
	a, err := p.AcquireReplayOwner("a")
	require.NoError(t, err)
	require.Equal(t, 1, calls)
	again, err := p.AcquireReplayOwner("a")
	require.NoError(t, err)
	require.Same(t, a, again)
	require.Equal(t, 1, calls)
	before := p.correlator.Stats().RetainedBytes
	p.newIngress = func(CaptureScope, ...uint16) (*Ingress, error) { return nil, errors.New("entropy unavailable") }
	_, err = p.AcquireReplayOwner("failed")
	require.ErrorContains(t, err, "entropy unavailable")
	require.Equal(t, before, p.correlator.Stats().RetainedBytes)
	require.Len(t, p.replayOwners, 1)
}

func TestCaptureReplayOwnerRetirementReleasesLookupAndKeepsCounters(t *testing.T) {
	p, err := NewCaptureProcessor(CaptureScope{})
	require.NoError(t, err)
	defer p.Close()
	owners := make([]*ReplayOwner, 8)
	for i := range owners {
		owners[i], err = p.AcquireReplayOwner(strings.Repeat("x", i+1))
		require.NoError(t, err)
	}
	at := time.Unix(100, 0)
	require.NoError(t, p.AdvanceReplayOwner(owners[0], at))
	obs, err := p.ProcessReplayOwner(owners[0], captureTestPacket(testIPPacket(false, 1812), at), layers.LinkTypeRaw, "file")
	require.NoError(t, err)
	require.NotNil(t, obs)
	before, _ := p.Stats()
	require.EqualValues(t, 1, before.Valid)
	for i := 0; i < 5; i++ {
		require.NoError(t, p.RetireReplayOwner(owners[i]))
	}
	require.Len(t, p.replayOwners, 3)
	require.Equal(t, 3, p.replayOwnerPeak, "sparse map was compacted")
	after, _ := p.Stats()
	require.Equal(t, before, after, "retired ingress counters remain cumulative")
	_, err = p.ProcessReplayOwner(owners[0], captureTestPacket(testIPPacket(false, 1812), at), layers.LinkTypeRaw, "file")
	require.Error(t, err)
	for i := 5; i < len(owners); i++ {
		require.NoError(t, p.RetireReplayOwner(owners[i]))
	}
	require.Nil(t, p.replayOwners)
	require.Zero(t, p.correlator.Stats().RetainedBytes)
	p.Close()
	after, _ = p.Stats()
	require.Equal(t, before, after)
	_, err = p.AcquireReplayOwner("closed")
	require.Error(t, err)
}

func TestCaptureReplayOwnerIdentityExhaustionIsInfrastructureError(t *testing.T) {
	p, err := NewCaptureProcessor(CaptureScope{})
	require.NoError(t, err)
	defer p.Close()
	owner, err := p.AcquireReplayOwner("owner")
	require.NoError(t, err)
	p.replayOwners[owner.Identity()].ingress.ids.sequence = math.MaxUint64
	before, correlation := p.Stats()
	_, err = p.ProcessReplayOwner(owner, captureTestPacket(testIPPacket(false, 1812), time.Unix(100, 0)), layers.LinkTypeRaw, "file")
	require.ErrorIs(t, err, ErrIdentityExhausted)
	after, afterCorrelation := p.Stats()
	require.Equal(t, before, after)
	require.Equal(t, correlation, afterCorrelation)
	require.Equal(t, uint64(math.MaxUint64), p.replayOwners[owner.Identity()].ingress.ids.sequence)
}
