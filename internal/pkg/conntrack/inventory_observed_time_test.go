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
