//go:build processor || tap || all

package processor

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type blockedReplayResponse struct {
	*mockStreamPacketsServer
	sequence                   uint64
	started, release, finished chan struct{}
}

func (s *blockedReplayResponse) Send(c *data.StreamControl) error {
	if c.AckSequence != s.sequence {
		return s.mockStreamPacketsServer.Send(c)
	}
	close(s.started)
	<-s.release
	close(s.finished)
	return context.Canceled
}

func TestReplacedRegistrationReleasesReplayPassDuringBlockedSend(t *testing.T) {
	for _, tc := range []struct {
		name     string
		sequence uint64
	}{{"readiness", 0}, {"acknowledgment", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			const source = "edge.example.test"
			p, _ := prepareReplayIngress(t, source)
			peer := replayPeerContext(t.Context(), source, "peer-1")
			register := func() context.Context {
				t.Helper()
				response, err := p.RegisterHunter(peer, &management.HunterRegistration{
					HunterId: source, PacketStreamRegistrationVersion: streamregistration.Version,
					PacketViewProfile:        packetwire.OriginalPacketViewProfile,
					OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
				})
				require.NoError(t, err)
				require.True(t, response.Accepted)
				require.EqualValues(t, streamregistration.Version, response.PacketStreamRegistrationVersion)
				out, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(peer, response.PacketStreamGeneration))
				return metadata.NewIncomingContext(peer, out)
			}
			id := packetwire.BestEffortReplayIdentity{ProducerSessionID: "capture", CaptureEpoch: "pass"}
			open, err := id.OpenBatch(source)
			require.NoError(t, err)
			messages := []*data.PacketBatch{open}
			if tc.sequence != 0 {
				messages = append(messages, &data.PacketBatch{
					HunterId: source, ProducerSessionId: id.ProducerSessionID, CaptureEpoch: id.CaptureEpoch, Sequence: 1,
					Packets: []*data.CapturedPacket{preparedCallPacket(t, "historical", 0, 0, 0)},
				})
			}
			old := &blockedReplayResponse{
				mockStreamPacketsServer: &mockStreamPacketsServer{ctx: register(), recvBatches: messages},
				sequence:                tc.sequence, started: make(chan struct{}), release: make(chan struct{}), finished: make(chan struct{}),
			}
			releaseTransport := sync.OnceFunc(func() { close(old.release) })
			defer releaseTransport()
			result := make(chan error, 1)
			go func() { result <- p.StreamPackets(old) }()
			select {
			case <-old.started:
			case err := <-result:
				t.Fatalf("stream ended before sending control: %v", err)
			case <-time.After(time.Second):
				t.Fatal("stream did not reach blocked send")
			}
			fresh, cancel := context.WithTimeout(register(), time.Second)
			defer cancel()
			select {
			case err := <-result:
				require.Equal(t, codes.Aborted, status.Code(err))
			case <-fresh.Done():
				t.Fatal("registered successor remains blocked by the old control send")
			}
			next := &mockStreamPacketsServer{ctx: fresh, recvBatches: []*data.PacketBatch{open}}
			require.NoError(t, p.StreamPackets(next))
			require.Len(t, next.sentControls, 1)
			require.Equal(t, tc.sequence, p.packetWorkSnapshot().GetProcessedPacketProducts())
			require.Empty(t, p.hunterManager.PacketBatchReports())
			// The framework normally cancels the transport on handler return.
			// Keep that write blocked until after the new owner has finished.
			releaseTransport()
			select {
			case <-old.finished:
			case <-time.After(time.Second):
				t.Fatal("old transport send did not return")
			}
		})
	}
}
