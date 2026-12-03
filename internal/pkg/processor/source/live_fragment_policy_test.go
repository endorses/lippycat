package source

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type liveFragmentFilter struct {
	sourcePolicyFilter
	generation atomic.Uint64
}

func (f *liveFragmentFilter) FragmentPolicyGeneration() uint64 { return f.generation.Load() }

func TestLiveFragmentGroupFencedAtQueuedHandoff(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{ProtocolMode: "voip", BatchSize: 1, BatchBuffer: 2})
	s.ctx = t.Context()
	t.Cleanup(s.radiusProcessor.Close)
	filter := &liveFragmentFilter{sourcePolicyFilter: sourcePolicyFilter{direct: true}}
	s.SetApplicationFilter(filter)
	s.SetRetainFragmentOriginals(true)
	require.NoError(t, s.bindLiveFragmentPolicyLocked())
	processLiveFragmentGroup(t, s, s.fragmentPolicy.current(), time.Now())
	held := originalRecordBatch(t, s)
	defer held.RunAfterProcess()
	require.Len(t, held.Envelopes, 1)
	group := held.Envelopes[0].FragmentOriginals
	require.Equal(t, 2, group.Len())
	require.Positive(t, group.PhysicalPolicyGeneration())
	filter.generation.Add(1)
	held.RunBeforeProcess()
	require.Empty(t, held.Envelopes)
	require.EqualValues(t, 1, s.Stats().QueuedBoundaryRefusedPacketProducts)
	held.RunAfterProcess()
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}

func TestLiveFragmentLearnedPromotionAndReinstall(t *testing.T) {
	at := time.Unix(1000, 0)
	rt, control := offlinePolicyRuntimeWithProof(t, at, 1, 1, nil)
	rules := rt.Store.ActiveRules()
	require.NoError(t, rt.Store.ApplySnapshot(control, 2, nil))
	s := NewLocalSource(LocalSourceConfig{ProcessorID: "tap", Interfaces: []string{"policy.pcapng"}, ProtocolMode: "voip", BatchSize: 1, BatchBuffer: 3})
	s.ctx = t.Context()
	t.Cleanup(s.radiusProcessor.Close)
	require.NoError(t, s.SetLearnedRuntime(rt, nil))
	s.SetRetainFragmentOriginals(true)
	require.NoError(t, s.bindLiveFragmentPolicyLocked())
	before := s.fragmentPolicy.current()
	require.NoError(t, rt.Store.ApplySnapshot(control, 3, rules))
	processLiveFragmentGroup(t, s, before, at)
	require.Empty(t, s.Batches(), "a newly learned owner cannot claim an earlier group")
	require.EqualValues(t, 1, s.Stats().CaptureQueueRetiredPacketProducts)
	require.Zero(t, s.Stats().PacketsDropped)
	processLiveFragmentGroup(t, s, s.fragmentPolicy.current(), at)
	held := originalRecordBatch(t, s)
	defer held.RunAfterProcess()
	require.NotNil(t, held.Envelopes[0].LearnedCaptureEvidence)
	require.NoError(t, rt.Store.ApplySnapshot(control, 4, nil))
	require.NoError(t, rt.Store.ApplySnapshot(control, 5, rules))
	held.RunBeforeProcess()
	require.Empty(t, held.Envelopes)
	require.EqualValues(t, 1, s.Stats().QueuedBoundaryRefusedPacketProducts)
	held.RunAfterProcess()

	processLiveFragmentGroup(t, s, s.fragmentPolicy.current(), at)
	fresh := originalRecordBatch(t, s)
	defer fresh.RunAfterProcess()
	fresh.RunBeforeProcess()
	require.Len(t, fresh.Envelopes, 1)
	require.NotNil(t, fresh.Envelopes[0].LearnedCaptureEvidence)
	require.Equal(t, 2, fresh.Envelopes[0].FragmentOriginals.Len())
	fresh.RunAfterProcess()
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}

func TestLiveFragmentOpaquePublisherRefusedBeforeOpen(t *testing.T) {
	for _, filter := range []ApplicationFilter{&sourcePolicyFilter{direct: true}, (*liveFragmentFilter)(nil)} {
		s := NewLocalSource(LocalSourceConfig{ProtocolMode: "voip", CaptureInterfaces: func() []pcaptypes.PcapInterface {
			t.Fatal("opaque policy reached live handle setup")
			return nil
		}})
		s.SetApplicationFilter(filter)
		s.SetRetainFragmentOriginals(true)
		require.ErrorContains(t, s.Start(t.Context()), "observable application and media policy generation")
	}
}

func processLiveFragmentGroup(t *testing.T, s *LocalSource, generation uint64, at time.Time) {
	t.Helper()
	s.processCapturedPacket(liveFragmentPacketInfo(t, generation, at), nil)
}
func liveFragmentPacketInfo(t *testing.T, generation uint64, at time.Time) capture.PacketInfo {
	t.Helper()
	raw := finiteLocalFrame(t, 1)
	packet := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}
	group, err := packetview.NewLiveFragmentOriginals([]packetview.FragmentRecord{
		{Data: []byte{1}, Capture: gopacket.CaptureInfo{Timestamp: at, CaptureLength: 1, Length: 1}, TimestampKnown: true},
		{Data: []byte{2}, Capture: gopacket.CaptureInfo{Timestamp: at, CaptureLength: 1, Length: 1}, PhysicalOrdinal: 1, TimestampKnown: true},
	}, generation)
	require.NoError(t, err)
	return capture.PacketInfo{Packet: packet, Interface: "policy.pcapng", LinkType: layers.LinkTypeEthernet, FragmentOriginals: group}
}

func TestLocalConnOnlyFragmentProofFencedWithoutDroppingLogicalPacket(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{ProtocolMode: "voip", BatchSize: 1, BatchBuffer: 2, RetainLiveConnFragments: true})
	s.ctx = t.Context()
	t.Cleanup(s.radiusProcessor.Close)
	filter := &liveFragmentFilter{sourcePolicyFilter: sourcePolicyFilter{direct: true}}
	s.SetApplicationFilter(filter)
	require.NoError(t, s.bindLiveFragmentPolicyLocked())
	for _, retire := range []bool{false, true} {
		info := liveFragmentPacketInfo(t, s.fragmentPolicy.current(), time.Unix(1600, 12))
		info.LiveUDPConnFragments, info.FragmentOriginals = info.FragmentOriginals, nil
		s.processCapturedPacket(info, nil)
		batch := originalRecordBatch(t, s)
		require.Len(t, batch.Envelopes, 1)
		envelope := batch.Envelopes[0]
		require.Same(t, info.LiveUDPConnFragments, envelope.NativeLiveUDPOriginals)
		require.Nil(t, envelope.FragmentOriginals)
		wire, err := batch.toProtoBatchE(grpcadapter.ToPacketBatchWithLiveFragmentOriginals)
		require.NoError(t, err)
		require.Len(t, wire.Packets, 1)
		require.Nil(t, wire.Packets[0].GetLiveFragmentOriginals())
		require.Equal(t, info.Packet.Data(), wire.Packets[0].Data)
		if retire {
			filter.generation.Add(1)
		}
		batch.RunBeforeProcess()
		require.Len(t, batch.Envelopes, 1)
		if retire {
			require.Nil(t, envelope.NativeLiveUDPOriginals)
		} else {
			require.Same(t, info.LiveUDPConnFragments, envelope.NativeLiveUDPOriginals)
		}
		batch.RunAfterProcess()
		require.Zero(t, s.Stats().QueuedBoundaryRefusedPacketProducts)
		require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
	}
}

func TestLocalConnEvidenceYieldsToSourceForwardingLimit(t *testing.T) {
	newSource := func(limit uint64) *LocalSource {
		s := NewLocalSource(LocalSourceConfig{ProtocolMode: "voip", BatchSize: 1, BatchBuffer: 1, RetainLiveConnFragments: true, ForwardingPayloadBytes: limit})
		s.ctx = t.Context()
		t.Cleanup(s.radiusProcessor.Close)
		s.SetApplicationFilter(&liveFragmentFilter{sourcePolicyFilter: sourcePolicyFilter{direct: true}})
		require.NoError(t, s.bindLiveFragmentPolicyLocked())
		return s
	}
	baseline := newSource(0)
	info := liveFragmentPacketInfo(t, baseline.fragmentPolicy.current(), time.Unix(1600, 12))
	group := info.FragmentOriginals
	info.FragmentOriginals = nil
	baseline.processCapturedPacket(info, nil)
	batch := originalRecordBatch(t, baseline)
	limit := baseline.ForwardingPayloadSnapshot().Bytes
	require.Positive(t, limit)
	batch.RunAfterProcess()
	s := newSource(limit)
	require.Equal(t, s.fragmentPolicy.current(), group.PhysicalPolicyGeneration())
	info.LiveUDPConnFragments = group
	s.processCapturedPacket(info, nil)
	held := originalRecordBatch(t, s)
	held.RunBeforeProcess()
	require.Len(t, held.Envelopes, 1)
	require.Nil(t, held.Envelopes[0].NativeLiveUDPOriginals)
	require.Equal(t, info.Packet.Data(), held.Envelopes[0].Data)
	require.Equal(t, limit, s.ForwardingPayloadSnapshot().Bytes)
	held.RunAfterProcess()
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}
