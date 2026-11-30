//go:build all

package hunt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

// A local observer of the processor's public subscription handler. The handler
// first polls the context after installing its subscription. Joining here makes
// the capture start deterministic, including when the hunter immediately hits EOF.
type voipReplaySubscriber struct {
	grpc.ServerStream
	ctx     context.Context
	ready   chan struct{}
	once    sync.Once
	batches chan *data.PacketBatch
}

func (s *voipReplaySubscriber) Context() context.Context {
	s.once.Do(func() { close(s.ready) })
	return s.ctx
}

func (s *voipReplaySubscriber) Send(batch *data.PacketBatch) error {
	select {
	case s.batches <- proto.CloneOf(batch):
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

func observeVoIPReplay(t *testing.T, receiver *processor.Processor) <-chan *data.PacketBatch {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	stream := &voipReplaySubscriber{ctx: ctx, ready: make(chan struct{}), batches: make(chan *data.PacketBatch, 8)}
	done := make(chan error, 1)
	go func() {
		done <- receiver.SubscribePackets(&data.SubscribeRequest{
			ClientId: "file-replay-observer", RawLinkTypeBits: packetwire.FullLinkTypeBits,
			PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
		}, stream)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				require.NoError(t, err)
			}
		case <-time.After(5 * time.Second):
			t.Error("packet observer did not stop")
		}
	})
	select {
	case <-stream.ready:
	case <-time.After(5 * time.Second):
		t.Fatal("packet observer did not register")
	}
	return stream.batches
}

func TestHuntVoIPFileReplayAmbiguousMediaPreservesOnlyDirectIP(t *testing.T) {
	const hunterID = "ambiguous-file-edge"
	const mediaPeer = "203.0.113.9"
	dir := t.TempDir()
	input := filepath.Join(dir, "shared-endpoint.pcap")
	certificate, key := voipReplayCertificate(t, dir, hunterID)
	ethernet := []byte{0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00}
	var frames [][]byte
	for _, user := range []string{"alice", "carol"} {
		invite := admissionMessage(retirementSDP("192.0.2.1", 10000))
		invite = bytes.ReplaceAll(invite, []byte("alice"), []byte(user))
		invite = bytes.ReplaceAll(invite, []byte("shared-id"), []byte(user+"-dialog"))
		invite = bytes.ReplaceAll(invite, []byte("branch=z9hG4bK-example"), []byte("branch=z9hG4bK-"+user))
		invite = bytes.ReplaceAll(invite, []byte(";tag=a"), []byte(";tag="+user))
		frames = append(frames, append(bytes.Clone(ethernet), admissionUDPPacket(t, "file", invite).Packet.Data()...))
	}
	// Only the RTP destination matches the IP filter. The two SIP frames
	// independently match distinct identity filters and claim the same endpoint.
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP(mediaPeer), Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 10000, DstPort: 20000}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	b := gopacket.NewSerializeBuffer()
	body := gopacket.Payload([]byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 7})
	require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, body))
	frames = append(frames, append(bytes.Clone(ethernet), b.Bytes()...))
	timestamps := []time.Time{time.Unix(1700000000, 11), time.Unix(1700000000, 22), time.Unix(1700000000, 33)}
	f, err := os.Create(input)
	require.NoError(t, err)
	w := pcapgo.NewWriterNanos(f)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, frame := range frames {
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: timestamps[i], CaptureLength: len(frame), Length: len(frame)}, frame))
	}
	require.NoError(t, f.Close())

	for _, policy := range []string{"identity-only", "identity-and-direct-IP"} {
		t.Run(policy, func(t *testing.T) {
			outDir := t.TempDir()
			output := filepath.Join(outDir, "selected.pcap")
			filters := []*management.Filter{
				{Id: "identity-alice", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true},
				{Id: "identity-carol", Type: management.FilterType_FILTER_SIP_USER, Pattern: "carol", Enabled: true},
			}
			want := 2
			if policy == "identity-and-direct-IP" {
				filters = append(filters, &management.Filter{Id: "media-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: mediaPeer, Enabled: true})
				want = 3
			}
			receiver := newVoIPReplayReceiver(t, outDir, output, certificate, key, filters...)
			packets := observeVoIPReplay(t, receiver)
			runVoIPFileReplay(t, hunterID, receiver.ListenAddr(), input, certificate, key, 1)
			require.EqualValues(t, want, receiver.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
			status, err := receiver.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: hunterID})
			require.NoError(t, err)
			require.Len(t, status.Hunters, 1)
			require.EqualValues(t, 1, status.Hunters[0].Stats.GetRtpOwnershipAmbiguous(), "both dialogs really claimed this media")
			require.Zero(t, status.Hunters[0].Stats.GetRtpOwnershipUnresolved())
			var observed []*data.CapturedPacket
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			for len(observed) < want {
				select {
				case batch := <-packets:
					require.Equal(t, hunterID, batch.HunterId)
					observed = append(observed, batch.Packets...)
				case <-ctx.Done():
					t.Fatalf("received %d of %d processor output packets", len(observed), want)
				}
			}
			require.Len(t, observed, want)
			file, err := os.Open(output)
			require.NoError(t, err)
			defer func() { require.NoError(t, file.Close()) }()
			reader, err := pcapgo.NewReader(file)
			require.NoError(t, err)
			require.Equal(t, layers.LinkTypeEthernet, reader.LinkType())
			for i, packet := range observed {
				require.Equal(t, frames[i], packet.Data)
				at, err := packetwire.PacketOriginalCaptureTime(packet)
				require.NoError(t, err)
				require.True(t, timestamps[i].Equal(at))
				raw, ci, err := reader.ReadPacketData()
				require.NoError(t, err)
				require.Equal(t, frames[i], raw)
				require.Equal(t, len(raw), ci.Length)
				require.Equal(t, len(raw), ci.CaptureLength)
				require.True(t, timestamps[i].Equal(ci.Timestamp))
				wantID := "media-ip"
				if i < 2 {
					user := []string{"alice", "carol"}[i]
					wantID = "identity-" + user
					require.Equal(t, user+"-dialog", packet.Metadata.GetSip().GetCallId())
				} else {
					require.NotNil(t, packet.Metadata.GetRtp())
					require.Nil(t, packet.Metadata.GetSip())
				}
				require.Equal(t, []string{wantID}, packet.MatchedFilterIds)
				require.Equal(t, []string{wantID}, packet.DirectMatchedFilterIds)
				require.Empty(t, packet.InheritedMatchedFilterIds)
			}
			_, _, err = reader.ReadPacketData()
			require.ErrorIs(t, err, io.EOF)
			t.Run("connection events", func(t *testing.T) {
				receiver, sink := newVoIPConnectionReceiver(t, t.TempDir(), certificate, key, filters...)
				runVoIPFileReplay(t, hunterID, receiver.ListenAddr(), input, certificate, key, 1, "--udp-only", "--forward-mode=events", "--event-delivery-profile=memory_only", "--event-spool-dir="+t.TempDir())
				require.Zero(t, receiver.GetStats().TotalPacketsReceived)
				sink.join()
				flows := make(map[uint16]events.ConnEvent)
				for len(sink.connections) > 0 {
					event := <-sink.connections
					env := event.Envelope()
					require.True(t, events.HasValidDeliveryIdentity(env))
					require.Equal(t, hunterID, env.NodeID)
					require.Equal(t, input, env.Provenance.InputFile)
					require.Equal(t, events.CaptureScopeFiltered, env.CaptureScope)
					require.True(t, env.Partial)
					_, duplicate := flows[env.Flow.SourcePort]
					require.False(t, duplicate)
					flows[env.Flow.SourcePort] = event
				}
				require.Len(t, flows, want-1)
				sip, found := flows[5060]
				require.True(t, found)
				require.True(t, timestamps[0].Equal(sip.Envelope().Timestamp))
				require.Equal(t, timestamps[1].Sub(timestamps[0]), sip.Duration)
				require.EqualValues(t, 2, sip.OriginPackets)
				require.EqualValues(t, len(frames[0])+len(frames[1])-2*len(ethernet), sip.OriginIPBytes)
				rtp, found := flows[10000]
				require.Equal(t, policy == "identity-and-direct-IP", found)
				if found {
					env := rtp.Envelope()
					require.Equal(t, mediaPeer, env.Flow.DestinationAddress.String())
					require.EqualValues(t, 20000, env.Flow.DestinationPort)
					require.True(t, timestamps[2].Equal(env.Timestamp))
					require.EqualValues(t, 1, rtp.OriginPackets)
					require.EqualValues(t, len(frames[2])-len(ethernet), rtp.OriginIPBytes)
				}
			})
		})
	}
}
