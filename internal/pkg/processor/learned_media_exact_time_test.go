//go:build processor || tap || all

package processor

import (
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func signedExactMediaFixture(t *testing.T, at time.Time) (*Processor, []byte, *management.MediaRule, *data.CapturedPacket) {
	t.Helper()
	config, signer := policyfixture.Config(t)
	config = policyfixture.Encrypted(t, config)
	state, err := filterpolicy.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, state.Close()) })
	start, end := at.Add(-time.Second).UnixNano(), at.Add(time.Second).UnixNano()
	snapshot := &management.PolicySnapshot{ProtocolVersion: 2, Domain: config.Domain, AuthorityId: config.AuthorityID, OwnerKind: "shared", Revision: 3, ValidFromNs: start, ValidUntilNs: end, SourceIds: []string{"edge"}, SelectionGrants: []*management.CaptureSelectionGrant{{Id: "grant", Revision: 1, ProcessorId: "processor", Purpose: management.CaptureSelectionPurpose_CAPTURE_SELECTION_PURPOSE_MEDIA, NotBeforeNs: start, ExpiresAtNs: end, Scopes: []*management.CaptureSelectionScope{{HunterId: "edge", Domain: 0}}}}}
	signed, err := state.Verifier().SignSnapshot(signer, snapshot)
	require.NoError(t, err)
	encoded, err := proto.Marshal(signed)
	require.NoError(t, err)
	rule := &management.MediaRule{Id: "selected-call", Revision: 1, Session: &management.MediaRuleSession{ProcessorId: "processor", Generation: 1}, Call: &management.MediaRuleCall{RegistrySession: 1, RegistryGeneration: 1, CallId: "call", SelectionRevision: 1, CapturePolicyRevision: 3, SelectionGrants: []*management.CaptureSelectionRef{{Id: "grant", Revision: 1}}}, Scopes: []*management.MediaRuleScope{{HunterId: "edge", Domain: 0}}, Endpoints: []*management.MediaRuleEndpoint{{Domain: 0, Address: "192.0.2.1", Port: 4000, Kind: management.MediaRuleEndpointKind_MEDIA_RULE_ENDPOINT_RTP}}, NotBeforeNs: start, ExpiresAtNs: end}
	rule, err = state.Verifier().SignMediaRule(signer, rule)
	require.NoError(t, err)
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("192.0.2.2")}
	udp := &layers.UDP{SrcPort: 4000, DstPort: 5000}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload([]byte{0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1})))
	packet := &data.CapturedPacket{Data: buf.Bytes(), LinkType: uint32(layers.LinkTypeRaw), CaptureLength: uint32(len(buf.Bytes())), OriginalLength: uint32(len(buf.Bytes())), TimestampNs: at.UnixNano(), ObservationDomainKnown: true}
	p := &Processor{sharedPolicy: &processorPolicy{config: config, state: state}}
	return p, encoded, rule, packet
}

func attachExactMediaSidecar(t *testing.T, packet *data.CapturedPacket, physical, effective time.Time) *data.CapturedPacket {
	t.Helper()
	packet = proto.Clone(packet).(*data.CapturedPacket)
	packet.CaptureLength = uint32(len(packet.Data))
	packet.OriginalLength = uint32(len(packet.Data))
	ci := func(at time.Time) *data.OfflineCaptureInfo {
		return &data.OfflineCaptureInfo{Timestamp: &data.OfflineCaptureTime{Seconds: at.Unix(), Nanoseconds: uint32(at.Nanosecond())}, CaptureLength: uint32(len(packet.Data)), OriginalLength: uint32(len(packet.Data))}
	}
	packet.TimestampNs = packetwire.OfflineLegacyTimestamp(physical)
	packet.PacketViewRecipe = &data.PacketViewRecipe{Version: 1}
	packet.OfflineProvenance = &data.OfflinePacketProvenance{Version: 1, InputFile: "media.pcapng", CaptureEpoch: "physical-epoch", Representation: 1, Derived: true, OriginalLinkType: packet.LinkType, EffectiveLinkType: packet.LinkType, OriginalCapture: ci(physical), EffectiveCapture: ci(effective), ObservationTime: &data.OfflineCaptureTime{Seconds: effective.Unix(), Nanoseconds: uint32(effective.Nanosecond())}, Context: &data.OfflineCaptureContext{Format: 2, ByteOrder: 1, LinkType: packet.LinkType, Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9}}
	_, err := packetwire.ValidateOfflinePacketProvenance(packet)
	require.NoError(t, err)
	return packet
}

func TestLearnedMediaArtifactUsesSignedOriginalTime(t *testing.T) {
	at := time.Now().Add(-time.Minute)
	p, policy, rule, raw := signedExactMediaFixture(t, at)
	packet := attachExactMediaSidecar(t, raw, at, at.Add(time.Hour))
	before := proto.Clone(packet)
	require.NoError(t, p.validateLearnedMediaArtifact(policy, packet, "edge", rule), "effective analysis time outside lease cannot replace authorized physical capture")
	require.True(t, proto.Equal(before, packet))
	denied := attachExactMediaSidecar(t, raw, at.Add(time.Hour), at)
	require.Error(t, p.validateLearnedMediaArtifact(policy, denied, "edge", rule), "effective time inside lease cannot authorize out-of-window physical capture")
	for name, mutate := range map[string]func(*data.CapturedPacket){
		"missing": func(p *data.CapturedPacket) {
			p.OfflineProvenance.Context.TimestampMissing = true
			p.OfflineProvenance.OriginalCapture.Timestamp = nil
			p.TimestampNs = 0
		},
		"representative": func(p *data.CapturedPacket) {
			p.OfflineProvenance.Representation = 2
			p.PacketViewRecipe = nil
			p.TimestampNs = packetwire.OfflineLegacyTimestamp(at.Add(time.Hour))
		},
		"malformed": func(p *data.CapturedPacket) { p.TimestampNs++ },
		"shadow":    func(p *data.CapturedPacket) { p.ProtoReflect().SetUnknown([]byte{0x9a, 1, 0}) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := proto.Clone(packet).(*data.CapturedPacket)
			mutate(bad)
			require.Error(t, p.validateLearnedMediaArtifact(policy, bad, "edge", rule))
		})
	}
	badRule := proto.Clone(rule).(*management.MediaRule)
	badRule.Call.RegistryGeneration++
	require.Error(t, p.validateLearnedMediaArtifact(policy, packet, "edge", badRule), "exact timestamps never relax signatures")
	legacy := proto.Clone(raw).(*data.CapturedPacket)
	require.NoError(t, p.validateLearnedMediaArtifact(policy, legacy, "edge", rule))
	legacy.TimestampNs = 0
	require.Error(t, p.validateLearnedMediaArtifact(policy, legacy, "edge", rule))
	original, err := packetwire.PacketOriginalCaptureTime(legacy)
	require.NoError(t, err)
	require.True(t, original.Equal(time.Unix(0, 0)), "legacy zero retains epoch semantics before signed bound rejection")
}

func TestLearnedMediaArtifactRejectsWideAliasAndKnownZeroSignedBounds(t *testing.T) {
	wide := time.Date(2600, 1, 1, 0, 0, 0, 0, time.UTC)
	alias := time.Unix(0, wide.UnixNano())
	require.False(t, alias.Equal(wide))
	p, policy, rule, raw := signedExactMediaFixture(t, alias)
	require.NoError(t, p.validateLearnedMediaArtifact(policy, raw, "edge", rule), "wrapped interval control is otherwise signed and authorized")
	for name, physical := range map[string]time.Time{"wide": wide, "known-go-zero": {}, "known-unix-zero": time.Unix(0, 0)} {
		t.Run(name, func(t *testing.T) {
			packet := attachExactMediaSidecar(t, raw, physical, alias)
			require.Error(t, p.validateLearnedMediaArtifact(policy, packet, "edge", rule), "exact native time must fit the existing signed interval format")
		})
	}
}
