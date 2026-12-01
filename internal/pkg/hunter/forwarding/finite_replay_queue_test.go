//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type finiteReplayStream struct {
	recordingStream
	version uint32
	batches chan *data.PacketBatch
	err     error
	closing chan struct{}
	closed  chan struct{}
}

type liveTCPTestStream struct {
	finiteReplayStream
	tcpVersion uint32
}

func (s *liveTCPTestStream) LiveTCPOriginalsVersion() uint32 {
	return s.tcpVersion
}

func TestLiveTCPOriginalsLosePhysicalPublicationBeforeSend(t *testing.T) {
	t.Run("v1", func(t *testing.T) { checkLiveTCPOriginalsLosePublication(t, packetwire.LiveTCPOriginalsVersion) })
	t.Run("v2", func(t *testing.T) {
		checkLiveTCPOriginalsLosePublication(t, packetwire.LiveTCPFragmentOriginalsVersion)
	})
}

func checkLiveTCPOriginalsLosePublication(t *testing.T, version uint32) {
	t.Helper()
	fragmented := version == packetwire.LiveTCPFragmentOriginalsVersion
	matcher := &revalidationFilter{}
	matcher.current.Store(true)
	var publication atomic.Uint64
	publication.Store(1)
	m, err := NewChecked(Config{
		PreserveLiveTCPOriginals:       true,
		PreserveFragmentedTCPOriginals: fragmented,
		LiveFragmentPolicyCurrent: func(generation uint64) bool {
			return publication.Load() == generation
		},
		ForwardingPayloadPool: payloadbudget.New(4096),
	}, &flowStats{}, nil, t.Context(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	m.applicationFilter = matcher
	peer := &liveTCPTestStream{finiteReplayStream: finiteReplayStream{batches: make(chan *data.PacketBatch, 1)}, tcpVersion: version}
	m.SetStream(peer)

	packet := selectedRevalidationPacket()
	packet.TCPOriginals = []*packetview.OriginalRecord{new(packetview.OriginalRecord)}
	packet.TCPOriginalOrdinals = []uint64{17}
	if fragmented {
		packet.TCPOriginalFragmentCompletions = []packetview.TCPFragmentCompletion{{Ordinal: 17, Known: true}}
	}
	packet.LiveTCPProvenance = &packetview.LiveTCPProvenance{PolicyGeneration: 1, CompletionOrdinal: 17}
	packet.DirectMatchedFilterIDs = []string{"withdrawn"}
	releases := 0
	packet.ReleaseRetainedPacket = func() { releases++ }
	m.stripStaleLiveTCPOriginals(packet)
	require.NotNil(t, packet.LiveTCPProvenance)
	require.NoError(t, packet.ReserveForwardingPayload(m.config.ForwardingPayloadPool))

	publication.Store(2)
	require.True(t, m.sendBatch(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{packet}}))
	require.Len(t, peer.batches, 1)
	wire := <-peer.batches
	require.Len(t, wire.Packets, 1)
	require.Equal(t, []byte{1}, wire.Packets[0].Data)
	require.Nil(t, wire.Packets[0].LiveTcpOriginals)
	require.Empty(t, packet.TCPOriginals)
	require.Empty(t, packet.TCPOriginalFragmentCompletions)
	require.Equal(t, 1, releases)
	require.Zero(t, m.config.ForwardingPayloadPool.Snapshot().Bytes)
}

func TestTCPOriginalsUseOnlyStillCurrentDirectProof(t *testing.T) {
	matcher := &revalidationFilter{}
	m := &Manager{applicationFilter: matcher}
	newSelected := func() *pipeline.PacketEnvelope {
		packet := selectedRevalidationPacket()
		packet.TCPOriginals = []*packetview.OriginalRecord{new(packetview.OriginalRecord)}
		packet.TCPOriginalOrdinals = []uint64{17}
		packet.TCPOriginalFragmentCompletions = []packetview.TCPFragmentCompletion{{Ordinal: 17, Known: true}}
		packet.DirectMatchedFilterIDs = []string{"withdrawn"}
		packet.InheritedMatchedFilterIDs = []string{"other-dialog"}
		packet.MatchedFilterIDs = []string{"other-dialog", "withdrawn"}
		return packet
	}
	matcher.current.Store(true)
	active := newSelected()
	m.projectIndependentTCPSelection(active)
	require.Len(t, active.TCPOriginals, 1)
	require.Equal(t, []uint64{17}, active.TCPOriginalOrdinals)
	require.Equal(t, []packetview.TCPFragmentCompletion{{Ordinal: 17, Known: true}}, active.TCPOriginalFragmentCompletions)
	require.Equal(t, []string{"withdrawn"}, active.MatchedFilterIDs)
	require.Empty(t, active.InheritedMatchedFilterIDs)

	matcher.current.Store(false)
	stale := newSelected()
	m.projectIndependentTCPSelection(stale)
	require.Empty(t, stale.TCPOriginals)
	require.Empty(t, stale.TCPOriginalOrdinals)
	require.Empty(t, stale.TCPOriginalFragmentCompletions)
	require.Equal(t, []byte{1}, stale.Data)
	require.Equal(t, []string{"other-dialog"}, stale.InheritedMatchedFilterIDs)
}

func (s *finiteReplayStream) OfflineProvenanceVersion() uint32 { return s.version }
func (*finiteReplayStream) PacketViewProfile() uint32          { return packetwire.OriginalPacketViewProfile }
func (s *finiteReplayStream) Send(b *data.PacketBatch) error {
	s.batches <- b
	return s.err
}

func (s *finiteReplayStream) CloseSend() error {
	if s.closing != nil {
		close(s.closing)
		<-s.closed
	}
	return nil
}

func replayQueuePacket(t *testing.T, ordinal uint64) *pipeline.PacketEnvelope {
	t.Helper()
	info := sipPacketInfo(t)
	const path = "replay.pcap"
	at := time.Unix(0, 37).UTC()
	ci := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(info.Packet.Data()), Length: len(info.Packet.Data()) + 3}
	info.Packet.Metadata().CaptureInfo = ci
	info.LinkType = layers.LinkTypeEthernet
	info.SourcePath = path
	info.SourceSequence = ordinal - 1
	info.ObservationTime, info.ObservationTimeKnown = at, true
	scope, err := observationscope.New(observationscope.Facts{CaptureEpoch: "physical-file-epoch", InputFile: path, FileArgumentIndexKnown: true})
	require.NoError(t, err)
	info.ObservationScope = scope
	info.Provenance = &offline.PacketProvenance{SourcePath: path, PhysicalOrdinal: ordinal, LogicalSequence: ordinal - 1,
		OriginalCapture: ci, OriginalLinkType: info.LinkType, EffectiveCapture: ci, EffectiveLinkType: info.LinkType,
		Context: offline.CaptureContext{Format: offline.CaptureFormatPCAP, ByteOrder: offline.CaptureLittleEndian, LinkType: uint32(info.LinkType), Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9}}
	return convertPacket(info, nil)
}

func newFiniteReplayProducer(t *testing.T, ctx context.Context, q *FiniteReplayQueue, stats *flowStats) *Manager {
	t.Helper()
	m, err := NewChecked(Config{BatchSize: 1, HunterID: "edge", FiniteReplayQueue: q}, stats, nil, ctx, q.batches)
	require.NoError(t, err)
	return m
}

func newFiniteReplaySender(t *testing.T, q *FiniteReplayQueue, stats *flowStats, version uint32) (*Manager, *finiteReplayStream, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	m, err := NewChecked(Config{FiniteReplayQueue: q, ExternalProducer: true, DeferAdmission: true, SlowSendInterval: time.Hour}, stats, nil, ctx, q.batches)
	require.NoError(t, err)
	s := &finiteReplayStream{recordingStream: recordingStream{ctx: ctx}, version: version, batches: make(chan *data.PacketBatch, 4)}
	m.SetStream(s)
	return m, s, func() { cancel(); m.Wait(); require.NoError(t, m.Close()) }
}

func requireReplayQueueBatch(t *testing.T, actual *data.PacketBatch, ordinal uint64, original *pipeline.PacketEnvelope) {
	t.Helper()
	require.Equal(t, ordinal, actual.Sequence)
	require.Len(t, actual.Packets, 1)
	packet := actual.Packets[0]
	require.Equal(t, original.Data, packet.Data)
	require.Equal(t, ordinal, packet.GetOfflineProvenance().GetPhysicalOrdinal())
	require.Equal(t, "physical-file-epoch", packet.GetOfflineProvenance().GetCaptureEpoch())
	physical, known, err := packetwire.PacketOriginalTimestamp(packet)
	require.NoError(t, err)
	require.True(t, known)
	require.Equal(t, time.Unix(0, 37).UTC(), physical)
	require.EqualValues(t, original.OriginalLength, packet.OriginalLength)
}

func TestFiniteReplayQueueWaitsForResumeAndSettlesInOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
		stats := &flowStats{}
		producer := newFiniteReplayProducer(t, t.Context(), queue, stats)
		defer func() { require.NoError(t, producer.Close()) }()
		sender, stream, stop := newFiniteReplaySender(t, queue, stats, packetwire.OfflineProvenanceVersion)
		defer stop()
		sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
		sender.ReleaseAdmission()

		first, second := replayQueuePacket(t, 1), replayQueuePacket(t, 2)
		require.True(t, producer.AddPacketToBatch(first))
		producer.SendBatch()
		require.True(t, producer.AddPacketToBatch(second))
		sealed := make(chan struct{})
		go func() { producer.SendBatch(); close(sealed) }()
		synctest.Wait()
		require.Empty(t, stream.batches)
		require.Len(t, queue.batches, 1)
		select {
		case <-sealed:
			t.Fatal("second batch completed while the queue was full")
		default:
		}
		require.Zero(t, stats.GetDropped())

		sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
		<-sealed
		require.NoError(t, sender.WaitDelivery(t.Context()))
		requireReplayQueueBatch(t, <-stream.batches, 1, first)
		requireReplayQueueBatch(t, <-stream.batches, 2, second)
		require.EqualValues(t, 2, stats.forwarded.Load())
		require.Zero(t, stats.GetDropped())
		require.False(t, queue.Incomplete())
	})
}

func TestFiniteReplayQueuePreservesUnsentHeadAcrossSenderReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
		stats := &flowStats{}
		producer := newFiniteReplayProducer(t, t.Context(), queue, stats)
		defer func() { require.NoError(t, producer.Close()) }()
		old, oldStream, stopOld := newFiniteReplaySender(t, queue, stats, packetwire.OfflineProvenanceVersion)
		defer stopOld()
		first, second := replayQueuePacket(t, 1), replayQueuePacket(t, 2)
		require.True(t, producer.AddPacketToBatch(first))
		producer.SendBatch()
		old.pacer.Admit()
		old.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_SLOW})
		old.ReleaseAdmission()
		synctest.Wait()
		require.Empty(t, oldStream.batches)
		require.Empty(t, queue.batches, "the first sender dequeued the head before its pacing wait")
		require.True(t, producer.AddPacketToBatch(second))
		producer.SendBatch()

		stopOld()
		require.False(t, queue.Incomplete())
		require.Zero(t, stats.GetDropped())
		newSender, stream, stopNew := newFiniteReplaySender(t, queue, stats, packetwire.OfflineProvenanceVersion)
		defer stopNew()
		newSender.ReleaseAdmission()
		require.NoError(t, newSender.WaitDelivery(t.Context()))
		requireReplayQueueBatch(t, <-stream.batches, 1, first)
		requireReplayQueueBatch(t, <-stream.batches, 2, second)
		require.EqualValues(t, 2, stats.forwarded.Load())
		require.Zero(t, queue.DiscardPending())
		require.Zero(t, stats.GetDropped())
	})
}

func TestFiniteReplayQueueHoldsSingleSenderThroughStreamClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
		stats := &flowStats{}
		old, outgoing, stopOld := newFiniteReplaySender(t, queue, stats, packetwire.OfflineProvenanceVersion)
		outgoing.closing, outgoing.closed = make(chan struct{}), make(chan struct{})
		old.ReleaseAdmission()
		synctest.Wait()
		require.True(t, queue.sending.Load())
		retired := make(chan struct{})
		go func() { stopOld(); close(retired) }()
		<-outgoing.closing
		defer func() {
			close(outgoing.closed)
			<-retired
			require.False(t, queue.sending.Load())
		}()

		// An overlapping generation cannot claim the queue while CloseSend still
		// belongs to its predecessor, even though the packet loop already exited.
		overlap, stream, stop := newFiniteReplaySender(t, queue, stats, packetwire.OfflineProvenanceVersion)
		defer stop()
		overlap.ReleaseAdmission()
		overlap.Wait()
		require.True(t, queue.sending.Load())
		require.Empty(t, stream.batches)
		require.False(t, queue.Incomplete())
	})
}

func TestFiniteReplayQueueUncertainHandoffStaysIncompleteAfterReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
		stats := &flowStats{}
		producer := newFiniteReplayProducer(t, t.Context(), queue, stats)
		defer func() { require.NoError(t, producer.Close()) }()
		old, faulted, stopOld := newFiniteReplaySender(t, queue, stats, packetwire.OfflineProvenanceVersion)
		defer stopOld()
		first, second := replayQueuePacket(t, 1), replayQueuePacket(t, 2)
		faulted.err = errors.New("uncertain send")
		require.True(t, producer.AddPacketToBatch(first))
		producer.SendBatch()
		old.ReleaseAdmission()
		<-faulted.batches
		old.Wait()
		stopOld()
		require.True(t, queue.Incomplete())
		require.Zero(t, queue.DiscardPending(), "an uncertain Send is never replayed")

		require.True(t, producer.AddPacketToBatch(second))
		producer.SendBatch()
		successor, stream, stop := newFiniteReplaySender(t, queue, stats, packetwire.OfflineProvenanceVersion)
		defer stop()
		successor.ReleaseAdmission()
		require.ErrorIs(t, successor.WaitDelivery(t.Context()), ErrDeliveryIncomplete)
		require.Len(t, stream.batches, 1)
		requireReplayQueueBatch(t, <-stream.batches, 2, second)
		require.Empty(t, stream.batches)
		require.EqualValues(t, 1, stats.forwarded.Load())
		require.EqualValues(t, 1, stats.GetDropped())
	})
}

func TestFiniteReplayQueueRefusesToDowngradeFileSidecars(t *testing.T) {
	for _, test := range []struct {
		name    string
		version uint32
		file    bool
	}{
		{name: "legacy peer", file: true},
		{name: "missing file facts", version: packetwire.OfflineProvenanceVersion},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
				stats := &flowStats{}
				producer := newFiniteReplayProducer(t, t.Context(), queue, stats)
				defer func() { require.NoError(t, producer.Close()) }()
				sender, stream, stop := newFiniteReplaySender(t, queue, stats, test.version)
				defer stop()
				envelope := packet()
				if test.file {
					envelope = replayQueuePacket(t, 1)
				}
				require.True(t, producer.AddPacketToBatch(envelope))
				producer.SendBatch()
				sender.ReleaseAdmission()
				require.ErrorIs(t, sender.WaitDelivery(t.Context()), ErrDeliveryIncomplete)
				require.True(t, queue.Incomplete())
				require.Empty(t, stream.batches)
				require.EqualValues(t, 1, stats.GetDropped())
				require.Zero(t, stats.forwarded.Load())
			})
		})
	}
}

func TestFiniteReplayQueueCancellationSettlesBlockedProducerOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
		collector := stats.New()
		var cutoff atomic.Bool
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		producer, err := NewChecked(Config{BatchSize: 1, HunterID: "edge", FiniteReplayQueue: queue, ShutdownCutoff: cutoff.Load}, collector, nil, ctx, queue.batches)
		require.NoError(t, err)
		defer func() { require.NoError(t, producer.Close()) }()
		first, second := replayQueuePacket(t, 1), replayQueuePacket(t, 2)
		var released atomic.Int32
		second.ReleaseRetainedPacket = func() { released.Add(1) }
		require.True(t, producer.AddPacketToBatch(first))
		producer.SendBatch()
		require.True(t, producer.AddPacketToBatch(second))
		sealed := make(chan struct{})
		go func() { producer.SendBatch(); close(sealed) }()
		synctest.Wait()
		require.Zero(t, released.Load())
		cutoff.Store(true)
		cancel()
		<-sealed
		require.EqualValues(t, 1, released.Load())
		snapshot := collector.ToProto(0)
		require.EqualValues(t, 1, snapshot.GetRetirementDiscards())
		require.EqualValues(t, 1, snapshot.GetShutdownDiscardedPacketProducts())
		require.Zero(t, snapshot.GetManagerRetirementDiscardedPacketProducts())
		require.True(t, queue.Incomplete())
		require.Len(t, queue.batches, 1)
		batch := <-queue.batches
		require.Same(t, first, batch.Packets[0])
		releasePayloads(batch.Packets)
	})
}

func TestFragmentReplayRequiresIndependentSelectionAfterRevalidation(t *testing.T) {
	manager := &Manager{applicationFilter: &revalidationFilter{}}
	manager.config.SignallingSelectionToken = [32]byte{9}
	remote := &pipeline.RemoteSignallingSelection{}
	token := pipeline.SelectionTokenSet{"surviving": {2}}
	for _, tc := range []struct {
		name    string
		packet  *pipeline.PacketEnvelope
		allowed bool
	}{
		{"ordinary", &pipeline.PacketEnvelope{LocalSelection: &pipeline.LocalSelectionProof{Direct: token}}, true},
		{"unlabelled inherited owners", &pipeline.PacketEnvelope{LocalSelection: &pipeline.LocalSelectionProof{Owners: []pipeline.SelectionTokenSet{token}}}, false},
		{"unlabelled remote signalling", &pipeline.PacketEnvelope{LocalSelection: &pipeline.LocalSelectionProof{RemoteSignalling: remote}}, false},
		{"direct survivor", &pipeline.PacketEnvelope{LocalSelection: &pipeline.LocalSelectionProof{Direct: token, RemoteSignalling: remote}}, true},
		{"revoked direct", &pipeline.PacketEnvelope{LocalSelection: &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet{"withdrawn": {1}}, RemoteSignalling: remote}}, false},
		{"source policy", &pipeline.PacketEnvelope{LocalSelection: &pipeline.LocalSelectionProof{SourcePolicy: [32]byte{9}, RemoteMedia: [32]byte{1}}}, true},
		{"attributed inherited with direct survivor", &pipeline.PacketEnvelope{LocalSelection: &pipeline.LocalSelectionProof{Direct: token}, InheritedMatchedFilterIDs: []string{"other"}, DirectMatchedFilterIDs: []string{"surviving", "second"}, MatchedFilterIDs: []string{"other", "surviving", "second"}}, true},
		{"validated signed grant with direct survivor", &pipeline.PacketEnvelope{LocalSelection: &pipeline.LocalSelectionProof{Direct: token}, CaptureSelectionProof: []byte("signed")}, true},
		{"inherited wire attribution alone", &pipeline.PacketEnvelope{InheritedMatchedFilterIDs: []string{"other"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.allowed, manager.projectIndependentFragmentSelection(tc.packet))
			if tc.allowed {
				require.Equal(t, tc.packet.DirectMatchedFilterIDs, tc.packet.MatchedFilterIDs)
				require.Empty(t, tc.packet.InheritedMatchedFilterIDs)
				require.False(t, tc.packet.HasCaptureEvidence())
			}
		})
	}
}

type fragmentRecipeReplayStream struct {
	finiteReplayStream
	recipe uint32
}

func (*fragmentRecipeReplayStream) FragmentOriginalsVersion() uint32 {
	return packetwire.FragmentOriginalsVersion
}
func (s *fragmentRecipeReplayStream) FragmentViewRecipeVersion() uint32 { return s.recipe }

func TestFiniteReplayQueueEncodesGroupsForCurrentStream(t *testing.T) {
	inner := sipPacketInfo(t).Packet.Data()
	plain := eventfixture.SIPFragmentFrames(t, false, 1, "plain")
	tunneled := eventfixture.UDPFragmentFrames(t, false, 2, 4789, append([]byte{8, 0, 0, 0, 0, 3, 0, 0}, inner...))
	path := filepath.Join(t.TempDir(), "groups.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	w := pcapgo.NewWriterNanos(file)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	frames := [][]byte{plain[1], plain[0], tunneled[1], tunneled[0]}
	for i, frame := range frames {
		ci := gopacket.CaptureInfo{Timestamp: time.Unix(1, int64(i)), CaptureLength: len(frame), Length: len(frame)}
		require.NoError(t, w.WritePacket(ci, frame))
	}
	require.NoError(t, file.Close())
	var packets []*pipeline.PacketEnvelope
	options := capture.CaptureOptions{SourceNodeID: "edge", ReassembleIPFragments: true, RetainFragmentOriginals: true}
	require.NoError(t, capture.RunOfflineSourceOrderStream(t.Context(), []string{path}, "", options, func(_ context.Context, in <-chan capture.PacketInfo) error {
		for info := range in {
			packets = append(packets, convertPacket(info, nil))
		}
		return nil
	}))
	require.Len(t, packets, 2)
	require.Equal(t, inner, packets[1].Data)
	basePeer := &fragmentRecipeReplayStream{finiteReplayStream: finiteReplayStream{version: packetwire.OfflineProvenanceVersion}}
	recipePeer := &fragmentRecipeReplayStream{finiteReplayStream: finiteReplayStream{version: packetwire.OfflineProvenanceVersion}, recipe: packetwire.FragmentViewRecipeVersion}
	plainBatch := &pipeline.PacketBatch{Packets: packets[:1]}
	for _, peer := range []*fragmentRecipeReplayStream{basePeer, recipePeer} {
		wire, err := encodeFiniteReplayBatch(true, 0, plainBatch, peer)
		require.NoError(t, err)
		group := wire.Packets[0].GetOfflineFragmentOriginals()
		require.Len(t, group.GetRecords(), 2)
		require.Equal(t, frames[0], group.Records[0].Data)
		require.Equal(t, frames[1], group.Records[1].Data)
		require.Nil(t, group.GetReassembledView())
	}
	// A replacement selected only the base profile. The retained batch cannot
	// go on that stream, and its refusal must not prevent a later plain batch.
	q := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
	counts := &flowStats{}
	sender, err := NewChecked(Config{PreserveFragmentOriginals: true, FiniteReplayQueue: q}, counts, nil, t.Context(), q.batches)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, sender.Close()) })
	basePeer.batches = make(chan *data.PacketBatch, 1)
	sender.SetStream(basePeer)
	require.True(t, sender.sendBatch(&pipeline.PacketBatch{Packets: packets}))
	require.Empty(t, basePeer.batches)
	require.True(t, q.Incomplete())
	require.EqualValues(t, 2, counts.GetDropped())
	require.True(t, sender.sendBatch(plainBatch))
	require.Len(t, basePeer.batches, 1)
	require.EqualValues(t, 1, counts.forwarded.Load())

	wire, err := encodeFiniteReplayBatch(true, 0, &pipeline.PacketBatch{Packets: packets}, recipePeer)
	require.NoError(t, err)
	require.Len(t, wire.Packets, 2)
	require.Equal(t, inner, wire.Packets[1].Data)
	group := wire.Packets[1].GetOfflineFragmentOriginals()
	require.Len(t, group.GetReassembledView().GetSteps(), 1)
	require.Len(t, group.GetRecords(), 2)
	require.Equal(t, frames[2], group.Records[0].Data)
	require.Equal(t, frames[3], group.Records[1].Data)
}
