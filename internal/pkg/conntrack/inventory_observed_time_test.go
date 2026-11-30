package conntrack

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

func TestInventoryEvidenceKnownYearZero(t *testing.T) {
	at := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	t.Run("TCP handshake and parser service", func(t *testing.T) {
		tr := evidenceTracker(t)
		input := tcpHandshake()
		for i := range input {
			input[i].Envelope.Timestamp = at.Add(time.Duration(i) * time.Second)
			input[i].TimestampKnown = true
			input[i].ClockDomain = clockdomain.Replay
		}
		observeEvidence(t, tr, input...)
		require.NoError(t, tr.SetAnalyzedServiceDomain(input[2].Envelope, "epoch-a", "tls", true, clockdomain.Replay))
		proof, err := tr.InventoryObservationDomain(input[2].Envelope, "epoch-a", clockdomain.Replay)
		require.NoError(t, err)
		require.NotNil(t, proof)
		require.Equal(t, events.EvidenceTCPHandshake, proof.Evidence.Host)
		require.Equal(t, events.EvidenceTCPHandshake, proof.Evidence.Service)
		require.Empty(t, tr.CloseDomain(clockdomain.Live))
		require.Len(t, tr.CloseDomain(clockdomain.Replay), 1)
	})
	for _, protocol := range []string{"dns", "ntp", "dhcp"} {
		t.Run(protocol+" request reply", func(t *testing.T) {
			tr := evidenceTracker(t)
			request := udpObservation(0, false, protocol, UDPRequest, 1, false)
			reply := udpObservation(1, true, protocol, UDPResponse, 1, true)
			request.Envelope.Timestamp = at
			reply.Envelope.Timestamp = at.Add(time.Second)
			request.TimestampKnown = true
			reply.TimestampKnown = true
			request.ClockDomain = clockdomain.Replay
			reply.ClockDomain = clockdomain.Replay
			observeEvidence(t, tr, request, reply)
			proof, err := tr.InventoryObservationDomain(reply.Envelope, "epoch-a", clockdomain.Replay)
			require.NoError(t, err)
			require.NotNil(t, proof)
			require.Equal(t, events.EvidenceUDPBidirectional, proof.Evidence.Host)
			require.NotEmpty(t, proof.Evidence.Service)
			require.Equal(t, protocol, proof.Evidence.Protocol)
			// Readiness does not relax the no-backward-evidence rule after the first record.
			stale := request
			stale.Envelope.Timestamp = at.Add(-time.Second)
			stale.UDP = &UDPEvidence{Protocol: protocol, Role: UDPRequest, Key: [32]byte{2}}
			observeEvidence(t, tr, stale)
			got := tr.CloseDomain(clockdomain.Replay)
			require.Len(t, got, 1)
			require.Equal(t, proof.Evidence, got[0].Evidence)
		})
	}
}

func TestNativeUDPInventoryRequestUsesElapsedExpiryAndPhysicalOrder(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		elapsed, physical     time.Duration
		wantHost, wantService bool
	}{
		{"hardware jump", time.Minute - time.Nanosecond, 24 * time.Hour, true, true},
		{"elapsed equality", time.Minute, time.Millisecond, true, false},
		{"backward response", time.Millisecond, -time.Nanosecond, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := evidenceTracker(t)
			req := udpObservation(0, false, "dns", UDPRequest, 7, false)
			reply := udpObservation(1, true, "dns", UDPResponse, 7, true)
			reply.Envelope.Timestamp = req.Envelope.Timestamp.Add(tc.physical)
			now := time.Time{}
			req.ClockDomain, reply.ClockDomain = clockdomain.NativeLiveFlow, clockdomain.NativeLiveFlow
			req.RetentionTime, reply.RetentionTime = &now, &now
			_, proof, err := tr.ObserveWithInventory(req)
			require.NoError(t, err)
			require.Nil(t, proof)
			now = now.Add(tc.elapsed)
			_, proof, err = tr.ObserveWithInventory(reply)
			require.NoError(t, err)
			if !tc.wantHost {
				require.Nil(t, proof)
				return
			}
			require.NotNil(t, proof)
			require.Equal(t, events.EvidenceUDPBidirectional, proof.Evidence.Host)
			require.Equal(t, tc.wantService, proof.Evidence.Service == events.EvidenceDNSExchange)
			require.Equal(t, req.Envelope.Timestamp, proof.Envelope().Timestamp)
		})
	}
}
