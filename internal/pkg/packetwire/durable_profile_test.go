package packetwire

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestDurableLiveFragmentBoundsAndIndependentProfiles(t *testing.T) {
	packet := &data.CapturedPacket{Data: []byte{1}, CaptureLength: 1, OriginalLength: 1, LinkType: 1, InterfaceName: "eth0",
		LiveFragmentOriginals: &data.LiveFragmentOriginals{Version: 1, CaptureEpoch: "native", PolicyGeneration: 1, OriginalLinkType: 1,
			Records: []*data.OfflineFragmentRecord{{Data: []byte{2}, Capture: &data.OfflineCaptureInfo{CaptureLength: 1, OriginalLength: 1}}},
		},
	}
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{packet}}
	require.NoError(t, ValidateDurablePacketBatchHeaders(batch, 0, 0, 1))
	require.Error(t, ValidateDurablePacketBatch(batch, 0, 0, 1), "committed records require assigned origin identity")
	batch.HunterId = "edge"
	require.NoError(t, ValidateDurablePacketBatch(batch, 0, 0, 1))
	require.NoError(t, ValidateDurablePacketBatch(batch, 1, 1, 1))
	require.ErrorIs(t, ValidateDurablePacketBatch(batch, 1, 1, 0), ErrLiveFragmentOriginalsUnsupported)
	encoded, err := proto.Marshal(batch)
	require.NoError(t, err)
	require.NoError(t, ValidateDurablePacketBatchWire(encoded, 0, 0, 1))
	require.NoError(t, ValidateDurablePacketBatchWire(encoded, 1, 1, 1))
	require.ErrorIs(t, ValidateDurablePacketBatchWire(encoded, 1, 1, 0), ErrLiveFragmentOriginalsUnsupported)

	file := &data.CapturedPacket{OfflineProvenance: &data.OfflinePacketProvenance{}}
	for _, mixed := range [][]*data.CapturedPacket{{file, packet}, {packet, file}} {
		other := &data.PacketBatch{HunterId: "edge", Packets: mixed}
		mixedWire, err := proto.Marshal(other)
		require.NoError(t, err)
		require.Error(t, ValidateDurablePacketBatchWire(mixedWire, 1, 1, 1))
		require.Error(t, ValidateDurablePacketBatchHeaders(other, 1, 1, 1))
	}
	fileWire, err := proto.Marshal(&data.PacketBatch{Packets: []*data.CapturedPacket{file}})
	require.NoError(t, err)
	require.ErrorIs(t, ValidateDurablePacketBatchWire(fileWire, 0, 0, 1), ErrOfflineProvenanceUnsupported)
	require.NoError(t, ValidateDurablePacketBatchWire(fileWire, 1, 0, 1))

	duplicate := proto.CloneOf(packet)
	duplicate.ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, LiveFragmentOriginalsFieldNumber, protowire.BytesType), nil))
	doubleWire, err := proto.Marshal(&data.PacketBatch{Packets: []*data.CapturedPacket{duplicate}})
	require.NoError(t, err)
	require.ErrorContains(t, ValidateDurablePacketBatchWire(doubleWire, 0, 0, 1), "duplicate")
	for len(packet.LiveFragmentOriginals.Records) <= constants.MaxIPFragmentRecords {
		packet.LiveFragmentOriginals.Records = append(packet.LiveFragmentOriginals.Records, &data.OfflineFragmentRecord{})
	}
	oversized, err := proto.Marshal(batch)
	require.NoError(t, err)
	require.Error(t, ValidateDurablePacketBatchWire(oversized, 0, 0, 1))
}

func TestDurableOfflineTCPBoundsAndProfileCollision(t *testing.T) {
	tcp := &data.CapturedPacket{OfflineTcpOriginals: &data.OfflineTCPOriginals{Version: OfflineTCPOriginalsVersion,
		Records: []*data.OfflineTCPRecord{{Data: []byte{1}}},
	}}
	encode := func(packets ...*data.CapturedPacket) []byte {
		t.Helper()
		wire, err := proto.Marshal(&data.PacketBatch{Packets: packets})
		require.NoError(t, err)
		return wire
	}
	file, ip, live, tcpVersion := OfflineProvenanceVersion, FragmentOriginalsVersion, LiveFragmentOriginalsVersion, OfflineTCPOriginalsVersion
	plain := &data.CapturedPacket{OfflineProvenance: &data.OfflinePacketProvenance{}}
	require.NoError(t, ValidateDurablePacketBatchWireWithTCPOriginals(encode(plain, tcp), file, ip, live, tcpVersion))
	require.ErrorIs(t, ValidateDurablePacketBatchWire(encode(tcp), file, ip, live), ErrOfflineTCPOriginalsUnsupported)
	require.ErrorIs(t, ValidateDurablePacketBatchWireWithTCPOriginals(encode(tcp), 0, 0, live, tcpVersion), ErrOfflineTCPOriginalsUnsupported)

	for _, other := range []*data.CapturedPacket{
		{OfflineFragmentOriginals: &data.OfflineFragmentOriginals{}},
		{LiveFragmentOriginals: &data.LiveFragmentOriginals{}},
		{LiveTcpOriginals: &data.LiveTCPOriginals{}},
	} {
		require.Error(t, ValidateDurablePacketBatchWireWithTCPOriginals(encode(tcp, other), file, ip, live, tcpVersion))
		require.Error(t, ValidateDurablePacketBatchWireWithTCPOriginals(encode(other, tcp), file, ip, live, tcpVersion))
	}
	duplicate := proto.CloneOf(tcp)
	duplicate.ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, OfflineTCPOriginalsFieldNumber, protowire.BytesType), nil))
	require.ErrorContains(t, ValidateDurablePacketBatchWireWithTCPOriginals(encode(duplicate), file, ip, live, tcpVersion), "duplicate")
	tcp.OfflineTcpOriginals.Records = make([]*data.OfflineTCPRecord, MaxOfflineTCPOriginalRecords+1)
	require.Error(t, ValidateDurablePacketBatchWireWithTCPOriginals(encode(tcp), file, ip, live, tcpVersion))
}

func durableOfflineTCPFixture() *data.PacketBatch {
	capture := &data.OfflineCaptureInfo{Timestamp: &data.OfflineCaptureTime{Seconds: 10}, CaptureLength: 1, OriginalLength: 1}
	packet := &data.CapturedPacket{
		Data: []byte{1}, CaptureLength: 1, OriginalLength: 1, LinkType: 1, TimestampNs: time.Unix(10, 0).UnixNano(),
		Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "call"}},
		OfflineProvenance: &data.OfflinePacketProvenance{
			Version: OfflineProvenanceVersion, InputFile: "replay.pcap", CaptureEpoch: "file-epoch", Derived: true, Representation: uint32(OfflineDerivedRepresentative),
			Context:         &data.OfflineCaptureContext{Format: 1, ByteOrder: 1, Snaplen: 65535, LinkType: 1, TimestampResolutionBase: 10, TimestampResolutionExponent: 9},
			OriginalCapture: capture, EffectiveCapture: capture, OriginalLinkType: 1, EffectiveLinkType: 1,
		},
		OfflineTcpOriginals: &data.OfflineTCPOriginals{Version: OfflineTCPOriginalsVersion, Records: []*data.OfflineTCPRecord{{Data: []byte{2}, Capture: capture}}},
	}
	return &data.PacketBatch{Packets: []*data.CapturedPacket{packet}}
}

func TestDurableOfflineTCPV2AdmissionAndRecoveryModes(t *testing.T) {
	const file, v1, v2 = OfflineProvenanceVersion, OfflineTCPOriginalsVersion, OfflineTCPFragmentOriginalsVersion
	legacy := durableOfflineTCPFixture()
	fragmented := proto.CloneOf(legacy)
	group := fragmented.Packets[0].OfflineTcpOriginals
	group.Version = v2
	group.Records[0].FragmentCompletionOrdinal = proto.Uint64(0)
	encode := func(batch *data.PacketBatch) []byte {
		t.Helper()
		encoded, err := proto.Marshal(batch)
		require.NoError(t, err)
		return encoded
	}
	for _, test := range []struct {
		batch   *data.PacketBatch
		version uint32
	}{{legacy, v1}, {fragmented, v2}} {
		wire := encode(test.batch)
		observed, err := OfflineTCPOriginalsBatchVersion(test.batch)
		require.NoError(t, err)
		require.Equal(t, test.version, observed)
		observed, err = DurablePacketBatchOfflineTCPVersion(wire, file, 0, 0, v2, 0)
		require.NoError(t, err)
		require.Equal(t, test.version, observed)
		for _, selected := range []uint32{v1, v2} {
			errs := []error{
				ValidateDurablePacketBatchWireWithOriginals(wire, file, 0, 0, selected, 0),
				ValidateDurablePacketBatchHeadersWithOriginals(test.batch, file, 0, 0, selected, 0),
				ValidateDurablePacketBatchWithOriginals(test.batch, file, 0, 0, selected, 0),
			}
			for _, err := range errs {
				require.Equal(t, selected == test.version, err == nil, err)
			}
		}
	}
	fieldOnV1 := proto.CloneOf(fragmented)
	fieldOnV1.Packets[0].OfflineTcpOriginals.Version = v1
	_, err := DurablePacketBatchOfflineTCPVersion(encode(fieldOnV1), file, 0, 0, v2, 0)
	require.ErrorIs(t, err, ErrOfflineTCPOriginalsUnsupported)
	require.Error(t, ValidateDurablePacketBatchHeadersWithOriginals(fieldOnV1, file, 0, 0, v1, 0))
	_, err = DurablePacketBatchOfflineTCPVersion(encode(fragmented), file, 0, 0, v1, 0)
	require.ErrorIs(t, err, ErrOfflineTCPOriginalsUnsupported)
	for _, mixed := range [][]*data.CapturedPacket{{legacy.Packets[0], fragmented.Packets[0]}, {fragmented.Packets[0], legacy.Packets[0]}} {
		batch := &data.PacketBatch{Packets: mixed}
		_, err := OfflineTCPOriginalsBatchVersion(batch)
		require.ErrorIs(t, err, ErrOfflineTCPOriginalsUnsupported)
		_, err = DurablePacketBatchOfflineTCPVersion(encode(batch), file, 0, 0, v2, 0)
		require.ErrorIs(t, err, ErrOfflineTCPOriginalsUnsupported)
	}
	plain := proto.CloneOf(legacy)
	plain.Packets[0].OfflineTcpOriginals = nil
	observed, err := OfflineTCPOriginalsBatchVersion(plain)
	require.NoError(t, err)
	require.Zero(t, observed)
	observed, err = DurablePacketBatchOfflineTCPVersion(encode(plain), file, 0, 0, v2, 0)
	require.NoError(t, err)
	require.Zero(t, observed)
}

func durableLiveTCPFixture() *data.PacketBatch {
	return &data.PacketBatch{Packets: []*data.CapturedPacket{{
		Data: []byte{1}, CaptureLength: 1, OriginalLength: 1, LinkType: 1,
		TimestampNs: time.Unix(10, 2).UnixNano(), InterfaceName: "eth0", InterfaceIndex: 7,
		Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "call"}},
		LiveTcpOriginals: &data.LiveTCPOriginals{
			Version: LiveTCPOriginalsVersion, CaptureEpoch: "native-capture", PolicyGeneration: 1,
			OriginalLinkType: 1, CompletionOrdinal: 12,
			Records: []*data.LiveTCPRecord{{
				Data: []byte{2}, PhysicalOrdinal: 12,
				Capture: &data.OfflineCaptureInfo{Timestamp: &data.OfflineCaptureTime{Seconds: 10, Nanoseconds: 2}, CaptureLength: 1, OriginalLength: 1, InterfaceIndex: 7},
			}},
		},
	}}}
}

func TestDurableLiveTCPV2AdmissionAndRecoveryModes(t *testing.T) {
	const file, fileV2 = OfflineProvenanceVersion, OfflineTCPFragmentOriginalsVersion
	const v1, v2 = LiveTCPOriginalsVersion, LiveTCPFragmentOriginalsVersion
	legacy := durableLiveTCPFixture()
	legacy.HunterId = "edge"
	fragmented := proto.CloneOf(legacy)
	group := fragmented.Packets[0].LiveTcpOriginals
	group.Version = v2
	group.Records[0].FragmentCompletionOrdinal = proto.Uint64(group.CompletionOrdinal)
	encode := func(batch *data.PacketBatch) []byte {
		t.Helper()
		encoded, err := proto.Marshal(batch)
		require.NoError(t, err)
		return encoded
	}
	for _, test := range []struct {
		batch   *data.PacketBatch
		version uint32
	}{{legacy, v1}, {fragmented, v2}} {
		wire := encode(test.batch)
		observed, err := LiveTCPOriginalsBatchVersion(test.batch)
		require.NoError(t, err)
		require.Equal(t, test.version, observed)
		offlineVersion, liveVersion, err := DurablePacketBatchTCPVersions(wire, file, 0, 0, fileV2, v2)
		require.NoError(t, err)
		require.Zero(t, offlineVersion)
		require.Equal(t, test.version, liveVersion)
		for _, selected := range []uint32{v1, v2} {
			errs := []error{
				ValidateDurablePacketBatchWireWithOriginals(wire, file, 0, 0, fileV2, selected),
				ValidateDurablePacketBatchHeadersWithOriginals(test.batch, file, 0, 0, fileV2, selected),
				ValidateDurablePacketBatchWithOriginals(test.batch, file, 0, 0, fileV2, selected),
			}
			for _, err := range errs {
				require.Equal(t, selected == test.version, err == nil, err)
			}
		}
	}
	fileBatch := durableOfflineTCPFixture()
	fileBatch.Packets[0].OfflineTcpOriginals.Version = fileV2
	gotOffline, gotLive, err := DurablePacketBatchTCPVersions(encode(fileBatch), file, 0, 0, fileV2, v1)
	require.NoError(t, err)
	require.Equal(t, fileV2, gotOffline)
	require.Zero(t, gotLive)
	_, _, err = DurablePacketBatchTCPVersions(encode(fragmented), file, 0, 0, fileV2, v1)
	require.ErrorIs(t, err, ErrLiveTCPOriginalsUnsupported)
	_, _, err = DurablePacketBatchTCPVersions(encode(fileBatch), file, 0, 0, OfflineTCPOriginalsVersion, v2)
	require.ErrorIs(t, err, ErrOfflineTCPOriginalsUnsupported)

	v1WithV2Field := proto.CloneOf(legacy)
	v1WithV2Field.Packets[0].LiveTcpOriginals.Records[0].FragmentCompletionOrdinal = proto.Uint64(0)
	_, _, err = DurablePacketBatchTCPVersions(encode(v1WithV2Field), file, 0, 0, fileV2, v2)
	require.ErrorIs(t, err, ErrLiveTCPOriginalsUnsupported)
	require.Error(t, ValidateDurablePacketBatchHeadersWithOriginals(v1WithV2Field, file, 0, 0, fileV2, v1))
	for _, other := range []*data.CapturedPacket{legacy.Packets[0], fileBatch.Packets[0]} {
		for _, packets := range [][]*data.CapturedPacket{{fragmented.Packets[0], other}, {other, fragmented.Packets[0]}} {
			mixed := &data.PacketBatch{HunterId: "edge", Packets: packets}
			_, _, err := DurablePacketBatchTCPVersions(encode(mixed), file, 0, 0, fileV2, v2)
			require.Error(t, err)
			require.Error(t, ValidateDurablePacketBatchWithOriginals(mixed, file, 0, 0, fileV2, v2))
		}
	}
	plain := &data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{1}}}}
	observed, err := LiveTCPOriginalsBatchVersion(plain)
	require.NoError(t, err)
	require.Zero(t, observed)
	gotOffline, gotLive, err = DurablePacketBatchTCPVersions(encode(plain), file, 0, 0, fileV2, v2)
	require.NoError(t, err)
	require.Zero(t, gotOffline)
	require.Zero(t, gotLive)
}

func TestDurableLiveTCPProfileIdentityAndBatchCollisions(t *testing.T) {
	batch := durableLiveTCPFixture()
	const file, fileGroups = OfflineProvenanceVersion, FragmentOriginalsVersion
	const liveGroups, fileTCP, liveTCP = LiveFragmentOriginalsVersion, OfflineTCPOriginalsVersion, LiveTCPOriginalsVersion
	require.NoError(t, ValidateDurablePacketBatchHeadersWithOriginals(batch, 0, 0, 0, 0, liveTCP))
	require.ErrorIs(t, ValidateDurablePacketBatchWithOriginals(batch, 0, 0, 0, 0, liveTCP), ErrLiveTCPOriginalsUnsupported)
	batch.HunterId = "edge\x00"
	require.ErrorIs(t, ValidateDurablePacketBatchHeadersWithOriginals(batch, 0, 0, 0, 0, liveTCP), ErrLiveTCPOriginalsUnsupported)
	batch.HunterId, batch.ProducerSessionId, batch.CaptureEpoch, batch.Sequence = "edge", "producer-session", "durable-epoch", 1
	wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(batch)
	require.NoError(t, err)
	require.NoError(t, ValidateDurablePacketBatchWireWithOriginals(wire, 0, 0, 0, 0, liveTCP))
	require.NoError(t, ValidateDurablePacketBatchWireWithOriginals(wire, file, fileGroups, liveGroups, fileTCP, liveTCP))
	require.NoError(t, ValidateDurablePacketBatchWithOriginals(batch, file, fileGroups, liveGroups, fileTCP, liveTCP))
	unchanged, err := proto.MarshalOptions{Deterministic: true}.Marshal(batch)
	require.NoError(t, err)
	require.Equal(t, wire, unchanged)
	require.ErrorIs(t, ValidateDurablePacketBatchWireWithOriginals(wire, file, fileGroups, liveGroups, fileTCP, 0), ErrLiveTCPOriginalsUnsupported)
	require.ErrorIs(t, ValidateDurablePacketBatchHeadersWithOriginals(batch, file, fileGroups, liveGroups, fileTCP, LiveTCPFragmentOriginalsVersion+1), ErrLiveTCPOriginalsUnsupported)
	require.ErrorIs(t, ValidateDurablePacketBatchWithOriginals(batch, file, fileGroups, liveGroups, fileTCP, 0), ErrLiveTCPOriginalsUnsupported)

	live := batch.Packets[0]
	_, filePacket := offlineCodecFixture(t, time.Unix(10, 2).UTC())
	for _, other := range []*data.CapturedPacket{
		filePacket,
		{OfflineFragmentOriginals: &data.OfflineFragmentOriginals{}},
		{LiveFragmentOriginals: &data.LiveFragmentOriginals{}},
		{OfflineTcpOriginals: &data.OfflineTCPOriginals{}},
	} {
		for _, ordered := range [][]*data.CapturedPacket{{live, other}, {other, live}} {
			mixed := &data.PacketBatch{HunterId: "edge", Packets: ordered}
			wire, err := proto.Marshal(mixed)
			require.NoError(t, err)
			require.Error(t, ValidateDurablePacketBatchWireWithOriginals(wire, file, fileGroups, liveGroups, fileTCP, liveTCP))
			require.Error(t, ValidateDurablePacketBatchHeadersWithOriginals(mixed, file, fileGroups, liveGroups, fileTCP, liveTCP))
			require.Error(t, ValidateDurablePacketBatchWithOriginals(mixed, file, fileGroups, liveGroups, fileTCP, liveTCP))
		}
	}
	// Prepared stores keep file and live representations in separate batches.
	fileBatch := &data.PacketBatch{HunterId: "edge", Packets: []*data.CapturedPacket{filePacket}}
	fileWire, err := proto.Marshal(fileBatch)
	require.NoError(t, err)
	require.NoError(t, ValidateDurablePacketBatchWireWithOriginals(fileWire, file, fileGroups, liveGroups, fileTCP, liveTCP))
	require.NoError(t, ValidateDurablePacketBatchWithOriginals(fileBatch, file, fileGroups, liveGroups, fileTCP, liveTCP))
}

func TestDurableLiveTCPPredecodeRejectsUnboundedOrAmbiguousRecords(t *testing.T) {
	const version = LiveTCPOriginalsVersion
	wrap := func(field protowire.Number, bytes []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(nil, field, protowire.BytesType), bytes)
	}
	validGroup, err := proto.Marshal(durableLiveTCPFixture().Packets[0].LiveTcpOriginals)
	require.NoError(t, err)
	sidecar := wrap(LiveTCPOriginalsFieldNumber, validGroup)
	for name, packet := range map[string][]byte{
		"duplicate sidecar": append(append([]byte(nil), sidecar...), sidecar...),
		"oversized epoch":   wrap(LiveTCPOriginalsFieldNumber, wrap(2, make([]byte, observationscope.MaxIdentifierBytes+1))),
		"ambiguous record":  wrap(LiveTCPOriginalsFieldNumber, wrap(6, append(wrap(1, []byte{1}), wrap(1, []byte{2})...))),
	} {
		t.Run(name, func(t *testing.T) {
			require.Error(t, ValidateDurablePacketBatchWireWithOriginals(wrap(4, packet), 0, 0, 0, 0, version))
		})
	}
	batch := durableLiveTCPFixture()
	group := batch.Packets[0].LiveTcpOriginals
	group.Records = append(group.Records, make([]*data.LiveTCPRecord, MaxLiveTCPOriginalRecords)...)
	wire, err := proto.Marshal(batch)
	require.NoError(t, err)
	require.Error(t, ValidateDurablePacketBatchWireWithOriginals(wire, 0, 0, 0, 0, version))
}

func TestDurableLiveTCPRejectsSelectionAndMonitorAuthority(t *testing.T) {
	const version = LiveTCPOriginalsVersion
	for name, alter := range map[string]func(*data.PacketBatch){
		"learned profile":  func(batch *data.PacketBatch) { batch.LearnedEvidenceVersions = []uint32{1} },
		"malformed policy": func(batch *data.PacketBatch) { batch.SignedCapturePolicy = []byte{0xff} },
		"monitor analysis": func(batch *data.PacketBatch) { batch.MonitorEventAnalysis = data.MonitorEventAnalysis(1) },
		"fallback selection proof": func(batch *data.PacketBatch) {
			batch.Packets = append(batch.Packets, &data.CapturedPacket{CaptureSelectionProof: []byte{1}})
		},
		"unknown SIP attribution": func(batch *data.PacketBatch) {
			batch.Packets[0].Metadata.Sip.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 100, protowire.VarintType), 1))
		},
		"completion mismatch": func(batch *data.PacketBatch) { batch.Packets[0].LiveTcpOriginals.CompletionOrdinal++ },
	} {
		t.Run(name, func(t *testing.T) {
			batch := durableLiveTCPFixture()
			batch.HunterId = "edge"
			alter(batch)
			require.Error(t, ValidateDurablePacketBatchHeadersWithOriginals(batch, 0, 0, 0, 0, version))
			require.Error(t, ValidateDurablePacketBatchWithOriginals(batch, 0, 0, 0, 0, version))
		})
	}
}
