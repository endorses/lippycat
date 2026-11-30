package radius

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestLiveCaptureRetentionPreservesPhysicalTimeAndOrdering(t *testing.T) {
	receipt := time.Now()
	owner, err := NewLiveCaptureProcessor(CaptureScope{OriginNodeID: "edge"}, CorrelatorConfig{
		Lifetime: 2 * time.Second, Now: func() time.Time { return receipt },
	})
	require.NoError(t, err)
	t.Cleanup(owner.Close)
	raw := testIPPacket(false, 1812)
	process := func(raw []byte, at time.Time) *Observation {
		return owner.ProcessLiveCapture(captureTestPacket(raw, at), layers.LinkTypeRaw, "eth0", nil, "current", true)
	}
	at := time.Unix(100, 0).UTC()
	require.NoError(t, owner.AdvanceCaptureBoundary(clockdomain.CaptureBoundary{Generation: 1, At: at, Epoch: "current"}))
	request := process(raw, at)
	require.Equal(t, AssociationRequest, request.Association.Status)
	require.Equal(t, at, request.Association.RequestFirstSeen)
	receipt = receipt.Add(time.Second)
	owner.AdvanceCaptureObservation(clockdomain.Live, at.AddDate(2, 0, 0), true)
	future := at.AddDate(1, 0, 0)
	response := process(radiusDomainResponse(raw), future)
	require.Equal(t, AssociationUnique, response.Association.Status)
	require.Equal(t, request.Association.RequestInstanceID, response.Association.RequestInstanceID)
	require.Equal(t, at, response.Association.RequestFirstSeen)
	require.Equal(t, future, response.Capture.Timestamp)
	receipt = receipt.Add(time.Second)
	require.Equal(t, AssociationExpired, process(radiusDomainResponse(raw), future).Association.Status)
	// Capture-time jumps cannot clear the quiet guard or restore a late response.
	future = future.AddDate(1, 0, 0)
	require.Equal(t, AssociationExpired, process(raw, future).Association.Status)
	receipt = receipt.Add(2 * time.Second)
	require.Equal(t, AssociationRequest, process(raw, future).Association.Status)
	require.Equal(t, AssociationMissing, process(radiusDomainResponse(raw), future.Add(-time.Second)).Association.Status)
	require.Equal(t, AssociationAmbiguous, process(radiusDomainResponse(raw), future).Association.Status)
}

func TestUntimedLiveProgressExpiresOnlyLiveRADIUS(t *testing.T) {
	receipt := time.Now()
	owner, err := NewLiveCaptureProcessor(CaptureScope{OriginNodeID: "edge"}, CorrelatorConfig{
		Lifetime: 2 * time.Second, Now: func() time.Time { return receipt },
	})
	require.NoError(t, err)
	t.Cleanup(owner.Close)
	raw := testIPPacket(false, 1812)
	at := time.Unix(99, 0)
	for _, domain := range []clockdomain.Domain{clockdomain.Live, clockdomain.Replay} {
		request := owner.ProcessDomain(domain, captureTestPacket(raw, at), layers.LinkTypeRaw, "eth0", nil)
		require.Equal(t, AssociationRequest, request.Association.Status)
	}
	receipt = receipt.Add(2 * time.Second)
	owner.AdvanceCaptureObservation(clockdomain.Live, time.Time{}, false)
	owner.AdvanceCaptureObservation(clockdomain.Replay, at.Add(time.Hour), false)
	_, stats := owner.Stats()
	require.Equal(t, 1, stats.Candidates)
	replay := owner.ProcessDomain(clockdomain.Replay, captureTestPacket(radiusDomainResponse(raw), at.Add(time.Second)), layers.LinkTypeRaw, "eth0", nil)
	require.Equal(t, AssociationUnique, replay.Association.Status)
	require.Equal(t, at, replay.Association.RequestFirstSeen)
}
