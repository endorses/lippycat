//go:build all

package hunter

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type finiteDNSReplayOpening struct {
	stream   uint32
	identity packetwire.BestEffortReplayIdentity
}

type finiteDNSReplayBatch struct {
	stream uint32
	batch  *data.PacketBatch
}

type reconnectingDNSFilePeer struct {
	pausedFilePolicyPeer
	registrations atomic.Uint32
	streams       atomic.Uint32
	opened        chan finiteDNSReplayOpening
	disconnect    chan struct{}
	firstReadDone chan struct{}
	resume        chan struct{}
	batches       chan finiteDNSReplayBatch
	eof           chan uint32
}

func (p *reconnectingDNSFilePeer) RegisterHunter(ctx context.Context, registration *management.HunterRegistration) (*management.RegistrationResponse, error) {
	p.registrations.Add(1)
	return p.pausedFilePolicyPeer.RegisterHunter(ctx, registration)
}

func (p *reconnectingDNSFilePeer) StreamPackets(stream data.DataService_StreamPacketsServer) error {
	number := p.streams.Add(1)
	if number > 3 {
		return status.Error(codes.FailedPrecondition, "unexpected replacement packet stream")
	}
	flow := data.FlowControl_FLOW_PAUSE
	if number == 3 {
		flow = data.FlowControl_FLOW_CONTINUE
	}
	identity, err := openFiniteDNSFileStream(stream, flow)
	if err != nil {
		return err
	}
	p.opened <- finiteDNSReplayOpening{stream: number, identity: identity}
	if number == 1 {
		return p.interruptBeforeSend(stream)
	}
	if number == 2 {
		select {
		case <-p.resume:
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
		if err := stream.Send(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME}); err != nil {
			return err
		}
	}
	for {
		batch, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			p.eof <- number
			return nil
		}
		if err != nil {
			return err
		}
		if err := identity.ValidateBatch("edge", batch); err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
		select {
		case p.batches <- finiteDNSReplayBatch{stream: number, batch: batch}:
		default:
			return status.Error(codes.FailedPrecondition, "too many replay batches")
		}
		if err := stream.Send(&data.StreamControl{AckSequence: batch.GetSequence()}); err != nil {
			return err
		}
	}
}

func (p *reconnectingDNSFilePeer) interruptBeforeSend(stream data.DataService_StreamPacketsServer) error {
	received := make(chan error, 1)
	go func() {
		defer close(p.firstReadDone)
		batch, err := stream.Recv()
		if err == nil {
			p.products.Add(uint64(len(batch.GetPackets())))
			err = status.Error(codes.FailedPrecondition, "payload sent before paused stream was retired")
		}
		received <- err
	}()
	select {
	case <-p.disconnect:
		return status.Error(codes.Unavailable, "interrupted paused packet stream")
	case err := <-received:
		return err
	case <-stream.Context().Done():
		return stream.Context().Err()
	}
}

func requireFiniteDNSReplayOpening(t *testing.T, peer *reconnectingDNSFilePeer, stream uint32) packetwire.BestEffortReplayIdentity {
	t.Helper()
	select {
	case opening := <-peer.opened:
		require.Equal(t, stream, opening.stream)
		return opening.identity
	case <-time.After(5 * time.Second):
		t.Fatalf("finite replay did not open stream %d", stream)
	}
	return packetwire.BestEffortReplayIdentity{}
}

func TestFiniteBestEffortResumesActiveDNSFileAcrossPacketStreamReplacement(t *testing.T) {
	const domain, rule = "reconnect.example.test", "dns-reconnect-rule"
	frame := nativeDNSFrame(t, domain)
	frames := make([][]byte, 16)
	for i := range frames {
		frames[i] = frame
	}
	originals := nativeDNSOriginals(t, frames...)
	peer := &reconnectingDNSFilePeer{
		pausedFilePolicyPeer: pausedFilePolicyPeer{initial: dnsNativeRule(rule, domain)},
		opened:               make(chan finiteDNSReplayOpening, 3),
		disconnect:           make(chan struct{}),
		firstReadDone:        make(chan struct{}),
		resume:               make(chan struct{}),
		batches:              make(chan finiteDNSReplayBatch, 2*len(originals)),
		eof:                  make(chan uint32, 2),
	}
	h, owners := newFiniteDNSFileHunter(t, peer, originals, 2, rule)
	owner := <-owners
	ctx, _, done := runFiniteHunter(t, h)
	first := requireFiniteDNSReplayOpening(t, peer, 1)
	require.Eventually(t, func() bool { return len(h.batchQueue) == 1 && owner.Stats().RetainedPackets > 0 }, 5*time.Second, time.Millisecond)
	producer := h.packetProducerForCallback()
	require.NotNil(t, producer)
	completion := h.captureManager.Completion()
	require.NotNil(t, completion)
	epoch := h.captureManager.ActiveCaptureEpoch()
	require.NotEmpty(t, epoch)
	captured := h.GetStatsCollector().GetCaptured()
	processed := owner.Stats().ProcessedPackets
	require.Greater(t, captured, uint64(1))
	require.Less(t, captured, uint64(len(originals)), "the physical reader must have unread records")
	require.Zero(t, h.GetStatsCollector().GetForwarded())
	require.NotZero(t, h.ForwardingPayloadSnapshot().Bytes)

	close(peer.disconnect)
	require.Equal(t, first, requireFiniteDNSReplayOpening(t, peer, 2))
	select {
	case <-peer.firstReadDone:
	case <-time.After(5 * time.Second):
		t.Fatal("interrupted packet stream did not retire")
	}
	require.Zero(t, peer.products.Load())
	require.Zero(t, h.GetStatsCollector().GetForwarded())
	// The reader can finish its bounded lookahead while native publication waits.
	readAfterReconnect := h.GetStatsCollector().GetCaptured()
	require.GreaterOrEqual(t, readAfterReconnect, captured)
	require.Less(t, readAfterReconnect, uint64(len(originals)))
	require.Equal(t, processed, owner.Stats().ProcessedPackets)
	require.Equal(t, epoch, h.captureManager.ActiveCaptureEpoch())
	require.Equal(t, completion.Done(), h.captureManager.Completion().Done())
	require.Same(t, producer, h.packetProducerForCallback())
	require.Len(t, h.batchQueue, 1)
	require.Positive(t, owner.Stats().RetainedPackets)
	require.False(t, h.bestEffortReplay.queue.Incomplete())
	select {
	case <-completion.Done():
		t.Fatal("physical reader retired while the same pass was paused")
	case <-producer.ProductionDone():
		t.Fatal("native producer retired while the same pass was paused")
	default:
	}

	close(peer.resume)
	repeat := requireFiniteDNSReplayOpening(t, peer, 3)
	require.NotEqual(t, first.CaptureEpoch, repeat.CaptureEpoch)
	require.NotEqual(t, first.ProducerSessionID, repeat.ProducerSessionID)
	require.NotEmpty(t, peer.eof, "the resumed stream must reach EOF before the repeat opens")
	require.EqualValues(t, 2, <-peer.eof)
	require.NoError(t, finiteHunterResult(t, done))
	require.NoError(t, ctx.Err())
	require.True(t, h.finiteCaptureCompleted.Load())
	require.EqualValues(t, 1, peer.registrations.Load())
	require.EqualValues(t, 3, peer.streams.Load())
	require.Len(t, peer.eof, 1)
	require.EqualValues(t, 3, <-peer.eof)
	require.EqualValues(t, 2*len(originals), h.GetStatsCollector().GetCaptured())
	require.EqualValues(t, 2*len(frames), h.GetStatsCollector().GetForwarded())
	require.Zero(t, h.GetStatsCollector().GetDropped())
	require.Empty(t, h.batchQueue)
	require.Zero(t, h.ForwardingPayloadSnapshot().Bytes)
	require.Len(t, owners, 1)
	repeatOwner := <-owners
	require.NotSame(t, owner, repeatOwner)
	for _, stats := range []dnscapture.PacketProcessorStats{owner.Stats(), repeatOwner.Stats()} {
		require.EqualValues(t, len(frames), stats.ForwardedPackets)
		require.Zero(t, stats.LostPackets)
		require.Zero(t, stats.RetainedPackets)
		require.Zero(t, stats.RetainedBytes)
	}

	repeatEpoch := h.captureManager.ActiveCaptureEpoch()
	require.NotEmpty(t, repeatEpoch)
	require.NotEqual(t, epoch, repeatEpoch)
	ordinals := map[uint32]uint64{2: 1, 3: 1} // Ordinal zero is the TCP SYN.
	batchSequences := make(map[uint32]uint64, 2)
	for len(peer.batches) != 0 {
		received := <-peer.batches
		batchSequences[received.stream]++
		require.Equal(t, batchSequences[received.stream], received.batch.GetSequence())
		wantEpoch := epoch
		if received.stream == 3 {
			wantEpoch = repeatEpoch
		}
		for _, packet := range received.batch.GetPackets() {
			ordinal := ordinals[received.stream]
			require.Less(t, ordinal, uint64(len(originals)))
			facts, err := packetwire.ValidateOfflinePacketProvenance(packet)
			require.NoError(t, err)
			require.Equal(t, ordinal, facts.Packet.PhysicalOrdinal)
			require.Equal(t, ordinal, facts.Packet.LogicalSequence)
			require.Equal(t, wantEpoch, facts.CaptureEpoch)
			require.Equal(t, h.config.OfflineFiles[0], facts.Packet.SourcePath)
			require.Equal(t, packetwire.OfflineOriginal, facts.Representation)
			require.Equal(t, originals[ordinal].Packet.Data(), packet.GetData())
			require.Equal(t, originals[ordinal].Packet.Metadata().Timestamp.UnixNano(), packet.GetTimestampNs())
			require.Equal(t, []string{rule}, packet.GetMatchedFilterIds())
			require.Equal(t, domain, packet.GetMetadata().GetDns().GetQueryName())
			ordinals[received.stream]++
		}
	}
	require.Equal(t, map[uint32]uint64{2: uint64(len(originals)), 3: uint64(len(originals))}, ordinals)
}
