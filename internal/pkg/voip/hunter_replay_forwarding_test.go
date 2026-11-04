//go:build hunter || all

package voip

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type exactReplayForwardRecord struct {
	info              capture.PacketInfo
	metadata          *data.PacketMetadata
	direct, inherited []string
	proof             []byte
	current           func() bool
}
type exactReplayForwarder struct {
	recordingHunterForwarder
	records chan exactReplayForwardRecord
}

func (f *exactReplayForwarder) ForwardPacketInfoWithCaptureSelectionProof(info capture.PacketInfo, metadata *data.PacketMetadata, direct, inherited []string, proof []byte, current func() bool) error {
	f.records <- exactReplayForwardRecord{info, metadata, append([]string(nil), direct...), append([]string(nil), inherited...), proof, current}
	return nil
}

func TestHunterNativeSIPUsesPacketInfoForwarderWithDerivedOrigin(t *testing.T) {
	forwarder := &exactReplayForwarder{records: make(chan exactReplayForwardRecord, 1)}
	buffers := NewBufferManager(time.Minute, 10)
	t.Cleanup(buffers.Close)
	handler := NewHunterForwardHandler(TestCallTracker(t), forwarder, buffers)
	t.Cleanup(handler.Close)
	handler.SetApplicationFilter(&hunterIdentityFilter{needle: "hunter-file", ids: []string{"selected"}})
	factory := NewSipStreamFactoryWithConfig(context.Background(), handler, *GetConfig(), nil)
	engine := pipeline.NewReassemblyEngine(factory, pipeline.DefaultReassemblyConfig())
	t.Cleanup(func() { require.NoError(t, engine.Close()) })
	processor := &VoIPPacketProcessor{assembler: engine}
	message := []byte("INVITE sip:b@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: hunter-file\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
	info := provenanceTestTCPPacket(t, 1, message)
	origin := *info.Provenance
	processor.ProcessPacket(info)
	select {
	case record := <-forwarder.records:
		got := record.info
		require.Equal(t, "hunter-file", record.metadata.GetSip().GetCallId())
		require.Equal(t, []string{"selected"}, record.direct)
		require.Equal(t, info.SourcePath, got.SourcePath)
		require.Equal(t, info.SourceIndex, got.SourceIndex)
		require.Equal(t, info.SourceSequence, got.SourceSequence)
		require.Equal(t, info.SourceInterfaceID, got.SourceInterfaceID)
		require.Equal(t, info.ObservationScope, got.ObservationScope)
		require.NotNil(t, got.Provenance)
		require.True(t, got.Provenance.Derived)
		require.Equal(t, offline.Locator{}, got.Provenance.Locator)
		require.Equal(t, origin.Context, got.Provenance.Context)
		require.Equal(t, origin.PhysicalOrdinal, got.Provenance.PhysicalOrdinal)
		require.Equal(t, origin.OriginalCapture, got.Provenance.OriginalCapture)
		require.Equal(t, got.Packet.Metadata().CaptureInfo, got.Provenance.EffectiveCapture)
		require.Equal(t, got.LinkType, got.Provenance.EffectiveLinkType)
		require.Equal(t, origin, *info.Provenance)
		require.Zero(t, forwarder.recordingHunterForwarder.count(), "exact PacketInfo must bypass lossy legacy callbacks")
	case <-time.After(5 * time.Second):
		t.Fatal("native hunter SIP did not reach PacketInfo forwarding")
	}
}

func TestHunterImmediateRTPRetainsFileOriginProofAndCurrentCheck(t *testing.T) {
	forwarder := &exactReplayForwarder{records: make(chan exactReplayForwardRecord, 1)}
	resolver := &policyRemoteResolver{active: true, generation: 1, grantProof: []byte("signed-selection")}
	buffers := NewBufferManager(time.Minute, 10)
	t.Cleanup(buffers.Close)
	handler := NewUDPPacketHandler(TestCallTracker(t), forwarder, buffers)
	t.Cleanup(handler.Close)
	require.NoError(t, handler.SetCapturePolicies(CapturePolicies{Signalling: SignallingNone, Media: MediaProcessor}, resolver))
	info := provenanceTestTCPPacket(t, 1, nil)
	info.Packet = createUDPPacket(30000, 45000, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1})
	info.Interface = "media-domain"
	info.LinkType = layers.LinkTypeEthernet
	info.Packet.Metadata().CaptureInfo = info.Provenance.OriginalCapture
	info.Packet.Metadata().CaptureLength = len(info.Packet.Data())
	info.Packet.Metadata().Length = len(info.Packet.Data())
	info.Provenance.OriginalCapture = info.Packet.Metadata().CaptureInfo
	require.True(t, handler.HandleUDPPacket(info, info.Packet.TransportLayer().(*layers.UDP)))
	record := <-forwarder.records
	require.Same(t, info.Provenance, record.info.Provenance, "unmodified RTP retains its original provenance")
	require.Equal(t, info.SourcePath, record.info.SourcePath)
	require.Equal(t, info.SourceIndex, record.info.SourceIndex)
	require.Equal(t, info.SourceSequence, record.info.SourceSequence)
	require.Equal(t, info.SourceInterfaceID, record.info.SourceInterfaceID)
	require.Equal(t, info.ObservationScope, record.info.ObservationScope)
	require.Equal(t, []byte("signed-selection"), record.proof)
	require.Equal(t, []string{"remote-filter"}, record.inherited)
	require.NotNil(t, record.current)
	require.True(t, record.current())
	resolver.mu.Lock()
	resolver.generation++
	resolver.mu.Unlock()
	require.False(t, record.current(), "preserving file origin cannot discard the current-policy guard")
	require.Zero(t, forwarder.recordingHunterForwarder.count())
}
