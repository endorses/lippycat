package source

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	evidence "github.com/endorses/lippycat/api/gen/learnedevidence"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func nativeEvidence() *evidence.LearnedCaptureEvidence {
	return &evidence.LearnedCaptureEvidence{Version: wire.EvidenceVersion, Candidates: []*evidence.LearnedCandidate{{BindingId: "binding", BindingRevision: 1, AdapterId: "diagnostic", ContextVersion: 1, SubjectId: "request", SubjectIncarnation: "request-1", AuthorityId: "processor", AuthorityGeneration: 1, AttributionContext: "diagnostic", Proof: &evidence.LearnedCandidate_ReferenceOnly{ReferenceOnly: true}}}}
}

func TestNativeObservedAnnotationsPreserveOwnedEvidenceTLSAndLiveStages(t *testing.T) {
	s := payloadSource(t, 0)
	info := buildUDPPacket(t, 9999, "native")
	p, err := convertPacketInfoChecked(info)
	require.NoError(t, err)
	p.Metadata = &data.PacketMetadata{Protocol: "DNS", Info: "local"}
	p.LearnedCaptureEvidence = nativeEvidence()
	expected := proto.Clone(p.LearnedCaptureEvidence)
	p.TlsKeys = &data.TLSSessionKeys{ClientRandom: []byte{1, 2, 3}, PreMasterSecret: []byte{4, 5, 6}, SrcIp: "192.0.2.1", DstIp: "192.0.2.2"}
	p.MatchedFilterIds = []string{"direct"}
	env, err := s.normalizeObservedLocalPacket(p, info)
	require.NoError(t, err)
	require.Same(t, &info.Packet.Data()[0], &env.Data[0], "native storage is retained without a second packet copy")
	require.False(t, env.Stages.Has(pipeline.StageDetected))
	require.False(t, env.Stages.Has(pipeline.StageAnalyzed))
	require.True(t, env.Stages.Has(pipeline.StageFiltered))
	p.LearnedCaptureEvidence.Candidates[0].SubjectIncarnation = "mutated"
	p.TlsKeys.ClientRandom[0] = 99
	p.TlsKeys.PreMasterSecret[0] = 99
	require.True(t, proto.Equal(expected, env.LearnedCaptureEvidence))
	require.Equal(t, []byte{1, 2, 3}, env.TLSKeys.ClientRandom)
	require.Equal(t, []byte{4, 5, 6}, env.TLSKeys.PreMasterSecret)
	require.NotNil(t, env.Metadata)
	p.CaptureSelectionProof = []byte("legacy")
	_, err = s.normalizeObservedLocalPacket(p, info)
	require.ErrorIs(t, err, pipeline.ErrContradictoryCaptureEvidence)
	p.CaptureSelectionProof = nil
	p.LearnedCaptureEvidence.Version++
	_, err = s.normalizeObservedLocalPacket(p, info)
	require.ErrorIs(t, err, learnedrules.ErrUnsupported)
}

func TestNativeObservedAnnotationsSuppressNonterminalMetadata(t *testing.T) {
	s := payloadSource(t, 0)
	// An outer UDP/VXLAN candidate without an extraction recipe is opaque.
	info := buildUDPPacket(t, 4789, string(make([]byte, 32)))
	raw := info.Packet.Data()
	original, err := packetview.NewOriginalRecord(raw, layers.LinkTypeEthernet, gopacket.CaptureInfo{Timestamp: info.Packet.Metadata().Timestamp, CaptureLength: len(raw), Length: len(raw)}, packetview.Recipe{Version: packetview.Version})
	require.NoError(t, err)
	view, err := packetview.Apply(original.Data(), original.LinkType(), original.Recipe())
	require.NoError(t, err)
	require.Equal(t, packetview.Opaque, view.Status)
	packetview.StampStatus(view.Packet, view.Status)
	info = capture.PacketInfo{Original: original, Packet: view.Packet, LinkType: view.LinkType}
	p, err := convertPacketInfoChecked(info)
	require.NoError(t, err)
	p.Metadata = &data.PacketMetadata{Protocol: "SIP", Sip: &data.SIPMetadata{CallId: "untrusted"}}
	env, err := s.normalizeObservedLocalPacket(p, info)
	require.NoError(t, err)
	require.Nil(t, env.Metadata)
	require.Equal(t, packetview.Opaque, packetview.StatusOf(env.Packet()))
	require.Same(t, original, env.Original)
}

func TestNativeObservedRADIUSClaimsKeepAuthoritySeparate(t *testing.T) {
	s := payloadSource(t, 0)
	info := buildUDPPacket(t, 9999, "not radius")
	info.RADIUS = &radius.Observation{Packet: info.Packet.Data()}
	p, err := convertPacketInfoChecked(info)
	require.NoError(t, err)
	p.Radius = &data.RADIUSObservation{} // Invalid grouped claim must not grant generic selection.
	p.MatchedFilterIds = []string{"generic"}
	p.DirectMatchedFilterIds = []string{"direct"}
	p.InheritedMatchedFilterIds = []string{"inherited"}
	env, err := s.normalizeObservedLocalPacket(p, info)
	require.NoError(t, err)
	require.Empty(t, env.MatchedFilterIDs)
	require.Empty(t, env.DirectMatchedFilterIDs)
	require.Empty(t, env.InheritedMatchedFilterIDs)
	require.Error(t, env.RADIUSValidationError)
	require.Nil(t, env.RADIUS, "a rejected claim cannot be revived from its native carrier")
	// Local capture metadata and timestamps retain their native values.
	require.Equal(t, info.Packet.Metadata().CaptureInfo, gopacket.CaptureInfo{Timestamp: env.CaptureTime, CaptureLength: env.CaptureLength, Length: env.OriginalLength, InterfaceIndex: info.Packet.Metadata().InterfaceIndex})
}
