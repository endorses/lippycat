package grpcadapter

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func offlineProvenanceEnvelope(t *testing.T, originalTime, effectiveTime time.Time, missing, transformed bool) *pipeline.PacketEnvelope {
	t.Helper()
	outer, inner := packetViewVXLAN(t)
	raw, analysis := inner, inner
	recipe := packetview.Recipe{Version: 1}
	if transformed {
		raw, analysis = outer, inner
		recipe.Steps = []packetview.Step{{Kind: packetview.VXLAN}}
	}
	originalInfo := gopacket.CaptureInfo{Timestamp: originalTime, CaptureLength: len(raw), Length: len(raw) + 7, InterfaceIndex: 0}
	effectiveInfo := originalInfo
	effectiveInfo.Timestamp = effectiveTime
	if transformed {
		effectiveInfo.CaptureLength, effectiveInfo.Length = len(analysis), len(analysis)
	}
	original, err := packetview.NewOriginalRecord(raw, layers.LinkTypeEthernet, originalInfo, recipe)
	require.NoError(t, err)
	scope, err := observationscope.New(observationscope.Facts{NodeID: "native-edge", CaptureEpoch: "physical-file-epoch", InputFile: "segment,one.pcapng.gz", FileArgumentIndex: 0, FileArgumentIndexKnown: true, FileSectionID: 2, FileSectionIDKnown: true, FileInterfaceID: 0, FileInterfaceIDKnown: true})
	require.NoError(t, err)
	return &pipeline.PacketEnvelope{Data: append([]byte(nil), analysis...), Original: original, LinkType: layers.LinkTypeEthernet, CaptureTime: effectiveTime, CaptureLength: effectiveInfo.CaptureLength, OriginalLength: effectiveInfo.Length,
		Source: pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, NodeID: "native-edge", CaptureEpoch: "transport-epoch", InterfaceName: "segment,one.pcapng.gz", InputFile: "segment,one.pcapng.gz", ObservationScope: scope, ObservationTime: effectiveTime, ObservationTimeKnown: true,
			PacketProvenance: &offline.PacketProvenance{Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureBigEndian, SectionID: 2, InterfaceID: 0, LinkType: uint32(layers.LinkTypeEthernet), Snaplen: 65535, TimestampResolutionBase: 2, TimestampResolutionExponent: 20, TimestampOffset: -37, TimestampMissing: missing}, SourcePath: "segment,one.pcapng.gz", SourceIndex: 0, PhysicalOrdinal: 7, LogicalSequence: 0, OriginalCapture: originalInfo, OriginalLinkType: layers.LinkTypeEthernet, EffectiveCapture: effectiveInfo, EffectiveLinkType: layers.LinkTypeEthernet, Derived: transformed, ViewRecipe: &recipe, Locator: offline.Locator{BackingID: 9, Offset: 200, Length: uint32(len(analysis))}}}}
}

func TestExplicitOfflineProvenancePreservesExactTimesAndFileFactsWithoutAuthority(t *testing.T) {
	for _, tc := range []struct {
		name      string
		original  time.Time
		effective time.Time
		missing   bool
	}{
		{"unix epoch", time.Unix(0, 0), time.Unix(0, 0), false},
		{"go zero available", time.Time{}, time.Time{}, false},
		{"wide positive", time.Unix(1<<40, 123), time.Unix(1<<40, 123), false},
		{"wide negative", time.Unix(-1<<40, 456), time.Unix(-1<<40, 456), false},
		{"missing synthetic zero", time.Time{}, time.Time{}, true},
		{"missing after timed highwater", time.Time{}, time.Unix(100, 123), true},
		{"missing synthetic wide", time.Time{}, time.Unix(1<<40, 789), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			native := offlineProvenanceEnvelope(t, tc.original, tc.effective, tc.missing, false)
			wire, err := ToCapturedPacketWithOfflineProvenance(native)
			require.NoError(t, err)
			require.NotNil(t, wire.OfflineProvenance)
			require.Equal(t, packetwire.OfflineLegacyTimestamp(tc.original), wire.TimestampNs)
			_, err = FromCapturedPacket(wire, pipeline.SourceProvenance{})
			require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
			for _, kind := range []pipeline.SourceKind{pipeline.SourceUnknown, pipeline.SourceGRPC} {
				decoded, err := FromCapturedPacketWithOfflineProvenance(wire, pipeline.SourceProvenance{Kind: kind, NodeID: "authenticated-forwarder", ProducerSessionID: "transport-session", CaptureEpoch: "receiver-transport"})
				require.NoError(t, err)
				require.Equal(t, kind, decoded.Source.Kind, "file provenance cannot upgrade ingress topology or trust")
				require.Equal(t, "authenticated-forwarder", decoded.Source.NodeID)
				require.Equal(t, "receiver-transport", decoded.Source.CaptureEpoch)
				require.Equal(t, "physical-file-epoch", decoded.Source.ObservationScope.CaptureEpoch())
				require.Equal(t, native.Source.InputFile, decoded.Source.InputFile)
				require.Equal(t, native.Source.PacketProvenance.Context, decoded.Source.PacketProvenance.Context)
				require.EqualValues(t, 7, decoded.Source.PacketProvenance.PhysicalOrdinal)
				require.Zero(t, decoded.Source.LogicalSequence)
				require.Equal(t, offline.Locator{}, decoded.Source.PacketProvenance.Locator, "remote facts never import a local backing lease")
				require.True(t, tc.original.Equal(decoded.Source.PacketProvenance.OriginalCapture.Timestamp))
				require.True(t, tc.effective.Equal(decoded.CaptureTime))
				require.True(t, decoded.Source.ObservationTimeKnown)
				require.True(t, tc.effective.Equal(decoded.Source.ObservationTime))
				argument, known := decoded.Source.ObservationScope.FileArgumentIndex()
				require.True(t, known)
				require.Zero(t, argument)
				section, known := decoded.Source.ObservationScope.FileSectionID()
				require.True(t, known)
				require.EqualValues(t, 2, section)
				iface, known := decoded.Source.ObservationScope.FileInterfaceID()
				require.True(t, known)
				require.Zero(t, iface)
				_, known = decoded.Source.ObservationScope.InterfaceIndex()
				require.False(t, known, "file interface zero cannot invent a backend interface index")
				_, known = decoded.Source.ObservationScope.Encapsulation()
				require.False(t, known, "sidecar does not claim complete local encapsulation scope")
			}
			physical, known, err := packetwire.PacketOriginalTimestamp(wire)
			require.NoError(t, err)
			require.Equal(t, !tc.missing, known)
			if known {
				require.True(t, tc.original.Equal(physical))
			}
		})
	}
}

func TestExplicitOfflineMissingPhysicalTimeWithoutOriginalOwner(t *testing.T) {
	highwater := time.Unix(1700000000, 123)
	native := offlineProvenanceEnvelope(t, time.Time{}, highwater, true, false)
	native.Original = nil
	native.Source.PacketProvenance.ViewRecipe = nil
	wire, err := ToCapturedPacketWithOfflineProvenance(native)
	require.NoError(t, err)
	require.Zero(t, wire.TimestampNs)
	require.Nil(t, wire.OfflineProvenance.OriginalCapture.Timestamp)
	decoded, err := FromCapturedPacketWithOfflineProvenance(wire, pipeline.SourceProvenance{Kind: pipeline.SourceGRPC})
	require.NoError(t, err)
	require.True(t, highwater.Equal(decoded.CaptureTime))
	require.True(t, decoded.Source.ObservationTimeKnown)
	require.True(t, highwater.Equal(decoded.Source.ObservationTime))
	require.True(t, decoded.Source.PacketProvenance.OriginalCapture.Timestamp.IsZero())
	reencoded, err := ToCapturedPacketWithOfflineProvenance(decoded)
	require.NoError(t, err)
	require.True(t, proto.Equal(wire, reencoded))
}

func TestExplicitOfflineDuplicatePathsAndSectionsKeepPhysicalIdentity(t *testing.T) {
	at := time.Unix(200, 3)
	first := offlineProvenanceEnvelope(t, at, at, false, false)
	second := offlineProvenanceEnvelope(t, at, at, false, false)
	second.Source.PacketProvenance.SourceIndex = 1
	second.Source.ArgumentIndex = 1
	second.Source.PacketProvenance.Context.SectionID = 3
	second.Source.PacketProvenance.PhysicalOrdinal = 8
	second.Source.PacketProvenance.LogicalSequence = 1
	second.Source.LogicalSequence = 1
	var scopeErr error
	second.Source.ObservationScope, scopeErr = observationscope.New(observationscope.Facts{CaptureEpoch: "physical-file-epoch", InputFile: second.Source.InputFile, FileArgumentIndex: 1, FileArgumentIndexKnown: true, FileSectionID: 3, FileSectionIDKnown: true, FileInterfaceIDKnown: true})
	require.NoError(t, scopeErr)
	wire, err := ToPacketBatchWithOfflineProvenance(&pipeline.PacketBatch{Source: pipeline.SourceProvenance{NodeID: "intermediary", CaptureEpoch: "changed-transport-epoch"}, Packets: []*pipeline.PacketEnvelope{first, second}})
	require.NoError(t, err)
	decoded, err := FromPacketBatchWithOfflineProvenance(wire)
	require.NoError(t, err)
	require.Len(t, decoded.Packets, 2)
	for i, packet := range decoded.Packets {
		require.Equal(t, first.Source.InputFile, packet.Source.InputFile)
		require.EqualValues(t, i, packet.Source.ArgumentIndex)
		require.EqualValues(t, i, packet.Source.LogicalSequence)
		require.EqualValues(t, 7+i, packet.Source.PacketProvenance.PhysicalOrdinal)
		require.EqualValues(t, 2+i, packet.Source.PacketProvenance.Context.SectionID)
		require.Equal(t, "changed-transport-epoch", packet.Source.CaptureEpoch)
		require.Equal(t, "physical-file-epoch", packet.Source.ObservationScope.CaptureEpoch())
		require.Equal(t, pipeline.SourceGRPC, packet.Source.Kind)
	}
	require.NotEqual(t, decoded.Packets[0].Source.ObservationScope.LocalKey(), decoded.Packets[1].Source.ObservationScope.LocalKey())
}

func TestExplicitOfflineOriginalRecipeAndRepresentativeDerivedRoundTrip(t *testing.T) {
	at := time.Unix(1<<40, 321)
	native := offlineProvenanceEnvelope(t, at, at, false, true)
	wire, err := ToCapturedPacketWithOfflineProvenance(native)
	require.NoError(t, err)
	require.True(t, wire.OfflineProvenance.Derived, "VXLAN analysis may be derived while retaining a physical original")
	decoded, err := FromCapturedPacketWithOfflineProvenance(wire, pipeline.SourceProvenance{Kind: pipeline.SourceGRPC})
	require.NoError(t, err)
	require.NotNil(t, decoded.Original)
	require.Equal(t, native.Original.Data(), decoded.Original.Data())
	require.Equal(t, native.Data, decoded.Data)
	reencoded, err := ToCapturedPacketWithOfflineProvenance(decoded)
	require.NoError(t, err)
	require.True(t, proto.Equal(wire, reencoded))

	native.Original = nil
	native.Source.PacketProvenance.ViewRecipe = nil
	wire, err = ToCapturedPacketWithOfflineProvenance(native)
	require.NoError(t, err)
	require.EqualValues(t, packetwire.OfflineDerivedRepresentative, wire.OfflineProvenance.Representation)
	require.Nil(t, wire.PacketViewRecipe)
	decoded, err = FromCapturedPacketWithOfflineProvenance(wire, pipeline.SourceProvenance{Kind: pipeline.SourceGRPC})
	require.NoError(t, err)
	require.Nil(t, decoded.Original, "completing-record metadata cannot masquerade as the full reconstructed original")
	require.True(t, decoded.Source.PacketProvenance.Derived)
	require.Equal(t, native.Data, decoded.Data)
}

func TestOfflineProvenanceDefaultBatchRefusalAndLegacyUnknownZero(t *testing.T) {
	native := offlineProvenanceEnvelope(t, time.Unix(100, 123), time.Unix(100, 123), false, false)
	ordinary, err := ToCapturedPacket(native)
	require.NoError(t, err)
	require.Nil(t, ordinary.OfflineProvenance, "default production encoder remains unchanged")
	batch, err := ToPacketBatchWithOfflineProvenance(&pipeline.PacketBatch{Source: pipeline.SourceProvenance{NodeID: "forwarder", CaptureEpoch: "transport-epoch"}, Packets: []*pipeline.PacketEnvelope{native}})
	require.NoError(t, err)
	_, err = FromPacketBatch(batch)
	require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
	decoded, err := FromPacketBatchWithOfflineProvenance(batch)
	require.NoError(t, err)
	require.Equal(t, pipeline.SourceGRPC, decoded.Packets[0].Source.Kind)
	batch.Packets[0].PacketViewRecipe.Version = 99
	_, err = FromPacketBatch(batch)
	require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported, "default refusal precedes legacy packet/recipe interpretation")
	_, err = FromPacketBatchWithOfflineProvenance(batch)
	require.Error(t, err, "explicit decoding still validates its full selected representation")
	legacy := &data.CapturedPacket{Data: []byte{1}, TimestampNs: 0}
	unknown, err := FromCapturedPacketWithOfflineProvenance(legacy, pipeline.SourceProvenance{})
	require.NoError(t, err)
	require.Equal(t, pipeline.SourceUnknown, unknown.Source.Kind)
	require.Nil(t, unknown.Source.PacketProvenance)
	require.False(t, unknown.Source.ObservationTimeKnown)
	_, known, err := packetwire.PacketOriginalTimestamp(legacy)
	require.NoError(t, err)
	require.False(t, known, "legacy zero stays unavailable, not an explicitly observed Unix epoch")
}

func TestExplicitOfflineUnknownFileEpochCannotInheritTransportEpoch(t *testing.T) {
	at := time.Unix(300, 123)
	native := offlineProvenanceEnvelope(t, at, at, false, false)
	facts := native.Source.ObservationScope.Facts()
	facts.CaptureEpoch = ""
	var err error
	native.Source.ObservationScope, err = observationscope.New(facts)
	require.NoError(t, err)
	wire, err := ToCapturedPacketWithOfflineProvenance(native)
	require.NoError(t, err)
	require.Empty(t, wire.OfflineProvenance.CaptureEpoch)
	decoded, err := FromCapturedPacketWithOfflineProvenance(wire, pipeline.SourceProvenance{Kind: pipeline.SourceGRPC, CaptureEpoch: "known-transport-epoch"})
	require.NoError(t, err)
	require.Equal(t, "known-transport-epoch", decoded.Source.CaptureEpoch)
	require.True(t, decoded.Source.ObservationScope.Available())
	require.Empty(t, decoded.Source.ObservationScope.CaptureEpoch())
	reencoded, err := ToCapturedPacketWithOfflineProvenance(decoded)
	require.NoError(t, err)
	require.Empty(t, reencoded.OfflineProvenance.CaptureEpoch)
	require.True(t, proto.Equal(wire, reencoded), "unknown physical identity cannot be inferred from the enclosing transport")
	decoded.Source.ObservationScope = observationscope.Scope{}
	reencoded, err = ToCapturedPacketWithOfflineProvenance(decoded)
	require.NoError(t, err)
	require.Empty(t, reencoded.OfflineProvenance.CaptureEpoch, "a missing remote scope cannot promote the transport epoch either")
}

func TestExplicitOfflineEncoderRejectsImmutableOriginalContradictions(t *testing.T) {
	for name, mutate := range map[string]func(*offline.PacketProvenance){
		"timestamp": func(p *offline.PacketProvenance) {
			p.OriginalCapture.Timestamp = p.OriginalCapture.Timestamp.Add(time.Second)
		},
		"capture length":  func(p *offline.PacketProvenance) { p.OriginalCapture.CaptureLength-- },
		"original length": func(p *offline.PacketProvenance) { p.OriginalCapture.Length++ },
		"interface":       func(p *offline.PacketProvenance) { p.OriginalCapture.InterfaceIndex++ },
		"link type":       func(p *offline.PacketProvenance) { p.OriginalLinkType = layers.LinkTypeRaw },
	} {
		t.Run(name, func(t *testing.T) {
			at := time.Unix(400, 123)
			native := offlineProvenanceEnvelope(t, at, at, false, false)
			mutate(native.Source.PacketProvenance)
			wire, err := ToCapturedPacketWithOfflineProvenance(native)
			require.Nil(t, wire)
			require.ErrorContains(t, err, "original capture differs from immutable owner")
		})
	}
}

func TestOfflineMixedBatchSelectsPerEnvelopeWithoutRelabeling(t *testing.T) {
	at := time.Unix(100, 3)
	original := offlineProvenanceEnvelope(t, at, at, false, true)
	representative := offlineProvenanceEnvelope(t, at, at, false, true)
	representative.Original = nil
	legacy := &pipeline.PacketEnvelope{Data: append([]byte(nil), original.Data...), CaptureTime: at, CaptureLength: len(original.Data), OriginalLength: len(original.Data), LinkType: original.LinkType, Source: pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture}}
	batch := &pipeline.PacketBatch{Source: pipeline.SourceProvenance{NodeID: "transport", ProducerSessionID: "session", CaptureEpoch: "transport-epoch"}, Sequence: 11, CreatedAt: at, Packets: []*pipeline.PacketEnvelope{original, legacy, representative}}
	before := append([]byte(nil), original.Original.Data()...)
	wire, err := ToPacketBatchWithOfflineProvenance(batch)
	require.NoError(t, err)
	require.Len(t, wire.Packets, 3)
	require.EqualValues(t, packetwire.OfflineOriginal, wire.Packets[0].OfflineProvenance.Representation)
	require.NotNil(t, wire.Packets[0].PacketViewRecipe)
	require.Equal(t, original.Original.Data(), wire.Packets[0].Data)
	require.Nil(t, wire.Packets[1].OfflineProvenance)
	require.EqualValues(t, packetwire.OfflineDerivedRepresentative, wire.Packets[2].OfflineProvenance.Representation)
	require.Nil(t, wire.Packets[2].PacketViewRecipe)
	require.Equal(t, representative.Data, wire.Packets[2].Data)
	require.Equal(t, before, original.Original.Data())
	require.Equal(t, pipeline.SourceLiveCapture, legacy.Source.Kind)
	require.Equal(t, "transport-epoch", wire.CaptureEpoch)
	require.Equal(t, "physical-file-epoch", wire.Packets[0].OfflineProvenance.CaptureEpoch)
	require.Equal(t, "physical-file-epoch", wire.Packets[2].OfflineProvenance.CaptureEpoch)
	// Unknown representations are not silently projected as original or legacy.
	wire.Packets[2].OfflineProvenance.Representation = 99
	_, err = FromPacketBatchWithOfflineProvenance(wire)
	require.Error(t, err)
}

func TestOfflineOriginalDerivedTimeWithoutRecipeRetainsRepresentation(t *testing.T) {
	physical, effective := time.Unix(100, 3), time.Unix(200, 4)
	native := offlineProvenanceEnvelope(t, physical, effective, false, false)
	native.Original = nil
	native.Source.PacketProvenance.Derived = true
	native.Source.OfflineRepresentation = uint32(packetwire.OfflineOriginal)
	wire, err := ToCapturedPacketWithOfflineProvenance(native)
	require.NoError(t, err)
	require.Nil(t, wire.PacketViewRecipe)
	require.EqualValues(t, packetwire.OfflineOriginal, wire.OfflineProvenance.Representation)
	decoded, err := FromCapturedPacketWithOfflineProvenance(wire, pipeline.SourceProvenance{Kind: pipeline.SourceGRPC})
	require.NoError(t, err)
	require.Nil(t, decoded.Original, "time-only derivation must not invent a byte owner or recipe")
	require.EqualValues(t, packetwire.OfflineOriginal, decoded.Source.OfflineRepresentation)
	projected, err := ToCapturedPacketWithOfflineProvenance(decoded)
	require.NoError(t, err)
	require.True(t, proto.Equal(wire, projected), "original representation cannot become representative merely because Derived is true")
	ci, err := packetwire.PacketOutputCaptureInfo(projected)
	require.NoError(t, err)
	require.True(t, ci.Timestamp.Equal(physical))
	at, err := packetwire.PacketAnalysisTime(projected)
	require.NoError(t, err)
	require.True(t, at.Equal(effective))
	decoded.Source.OfflineRepresentation = 99
	_, err = ToCapturedPacketWithOfflineProvenance(decoded)
	require.ErrorContains(t, err, "unknown representation")
	decoded.Source.PacketProvenance = nil
	_, err = ToPacketBatchWithOfflineProvenance(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{decoded}})
	require.Error(t, err, "explicit representation without its facts cannot fall back to legacy")
}
