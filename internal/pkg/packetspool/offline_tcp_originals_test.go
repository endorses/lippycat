package packetspool

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func tcpOriginalsSpoolBatch(t *testing.T) *data.PacketBatch {
	t.Helper()
	frame := func(sequence uint32, payload string) []byte {
		link := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{0, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
		tcp := &layers.TCP{SrcPort: 5060, DstPort: 5060, Seq: sequence, ACK: true}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
		buf := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, link, ip, tcp, gopacket.Payload(payload)))
		return buf.Bytes()
	}
	const message = "OPTIONS sip:example.test SIP/2.0\r\nCall-ID: finite-custody\r\nCSeq: 13 OPTIONS\r\nContent-Length: 0\r\n\r\n"
	const split = 30
	first, last, logical := frame(100, message[:split]), frame(100+split, message[split:]), frame(100, message)
	batch := provenanceSpoolBatch(t)
	packet := batch.Packets[0]
	value, err := packetwire.OfflineProvenanceFromProto(packet.OfflineProvenance)
	require.NoError(t, err)
	at := time.Unix(100, 8)
	info := func(frame []byte, at time.Time) gopacket.CaptureInfo {
		return gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame)}
	}
	firstInfo, lastInfo := info(first, at.Add(-time.Nanosecond)), info(last, at)
	value.Packet.Context = offline.CaptureContext{Format: offline.CaptureFormatPCAP, ByteOrder: offline.CaptureLittleEndian,
		LinkType: uint32(layers.LinkTypeEthernet), Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9}
	value.Packet.OriginalLinkType, value.Packet.EffectiveLinkType = layers.LinkTypeEthernet, layers.LinkTypeEthernet
	value.ObservationTime = at
	value.Packet.OriginalCapture, value.Packet.EffectiveCapture = lastInfo, info(logical, at)
	value.Packet.Derived, value.Representation = true, packetwire.OfflineDerivedRepresentative
	packet.Data, packet.CaptureLength, packet.OriginalLength, packet.LinkType = logical, uint32(len(logical)), uint32(len(logical)), uint32(layers.LinkTypeEthernet)
	packet.TimestampNs = packetwire.OfflineLegacyTimestamp(at)
	packet.InterfaceIndex = 0
	packet.Metadata = &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "finite-custody", Method: "OPTIONS", CseqMethod: "OPTIONS", CseqNumber: 13}}
	packet.OfflineProvenance, err = packetwire.OfflineProvenanceToProto(value)
	require.NoError(t, err)
	makeOriginal := func(frame []byte, ci gopacket.CaptureInfo) *packetview.OriginalRecord {
		record, err := packetview.NewOriginalRecord(frame, layers.LinkTypeEthernet, ci, packetview.Recipe{Version: packetview.Version})
		require.NoError(t, err)
		return record
	}
	packet.OfflineTcpOriginals, err = packetwire.BorrowOfflineTCPOriginals(packet,
		[]*packetview.OriginalRecord{makeOriginal(first, firstInfo), makeOriginal(last, lastInfo)},
		[]uint64{value.Packet.PhysicalOrdinal - 1, value.Packet.PhysicalOrdinal})
	require.NoError(t, err)
	return batch
}

func TestPacketSpoolOfflineTCPProfilePreservesBacklogAndRotation(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprintf("encrypted=%t", encrypted), func(t *testing.T) {
			cfg := epochConfig(t, encrypted)
			s := createSpool(t, cfg)
			id := s.Identity()
			var accepted []*data.PacketBatch
			retain := func(batch *data.PacketBatch) {
				t.Helper()
				result, err := s.Enqueue(batch)
				require.NoError(t, err)
				require.True(t, result.Stored)
				accepted = append(accepted, result.Batch)
			}
			retain(packet("legacy pending"))
			retainLegacyBytes := func() []byte {
				t.Helper()
				encoded, err := os.ReadFile(filepath.Join(cfg.Directory, recordName(1)))
				require.NoError(t, err)
				return encoded
			}
			oldBytes := retainLegacyBytes()
			if encrypted {
				require.NoError(t, s.PrepareLiveFragmentOriginals(packetwire.LiveFragmentOriginalsVersion))
				retain(liveFragmentSpoolBatch(t))
			}
			group := tcpOriginalsSpoolBatch(t)
			before := cloneState(s.state)
			result, err := s.Enqueue(group)
			require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
			require.Equal(t, Result{}, result)
			require.Equal(t, before, s.state)
			require.NoError(t, s.PrepareOfflineTCPOriginals(0))
			require.ErrorIs(t, s.PrepareOfflineTCPOriginals(packetwire.OfflineTCPFragmentOriginalsVersion), packetwire.ErrOfflineTCPOriginalsUnsupported)
			require.NoError(t, s.PrepareOfflineTCPOriginals(packetwire.OfflineTCPOriginalsVersion))
			require.NoError(t, s.PrepareOfflineTCPOriginals(packetwire.OfflineTCPOriginalsVersion))
			require.ErrorIs(t, s.PrepareOfflineTCPOriginals(0), packetwire.ErrOfflineTCPOriginalsUnsupported)
			require.EqualValues(t, offlineTCPCheckpointVersion, s.state.Version)
			require.Equal(t, before.Records, s.state.Records)
			require.Equal(t, id, s.Identity())
			require.Equal(t, oldBytes, retainLegacyBytes())
			retain(group)
			before = cloneState(s.state)
			require.ErrorIs(t, s.PrepareOfflineTCPOriginals(packetwire.OfflineTCPFragmentOriginalsVersion), packetwire.ErrOfflineTCPOriginalsUnsupported)
			require.Equal(t, before, s.state)
			if !encrypted {
				require.NoError(t, s.PrepareLiveFragmentOriginals(packetwire.LiveFragmentOriginalsVersion))
				retain(liveFragmentSpoolBatch(t))
			}
			require.NoError(t, s.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
			retain(fragmentSpoolBatch(t))
			require.EqualValues(t, offlineTCPCheckpointVersion, s.state.Version)
			last := uint64(len(accepted))
			require.NoError(t, s.SealForRetirement(t.Context(), id, last))
			s = reopenEpochSpool(t, cfg, s)
			require.Equal(t, packetwire.OfflineTCPOriginalsVersion, s.OfflineTCPOriginalsVersion())
			require.Equal(t, packetwire.OfflineProvenanceVersion, s.OfflineProvenanceVersion())
			recovered, err := s.BatchesAfter(0, len(accepted))
			require.NoError(t, err)
			require.Len(t, recovered, len(accepted))
			for i, old := range accepted {
				require.True(t, proto.Equal(old, recovered[i]))
				beforeDigest, err := packetreceipt.BatchDigest(old)
				require.NoError(t, err)
				afterDigest, err := packetreceipt.BatchDigest(recovered[i])
				require.NoError(t, err)
				require.Equal(t, beforeDigest, afterDigest)
			}
			ack(t, s, last)
			require.ErrorIs(t, s.RotateCaptureEpoch(t.Context(), "next-pass"), ErrRetirementPending)
			require.NoError(t, s.ConfirmRetirement(id))
			require.NoError(t, s.RotateCaptureEpoch(t.Context(), "next-pass"))
			s = reopenEpochSpool(t, cfg, s)
			require.EqualValues(t, offlineTCPCheckpointVersion, s.state.Version)
			require.Equal(t, packetwire.OfflineTCPOriginalsVersion, s.OfflineTCPOriginalsVersion())
			require.Equal(t, packetwire.LiveFragmentOriginalsVersion, s.LiveFragmentOriginalsVersion())
			require.Equal(t, packetwire.FragmentOriginalsVersion, s.FragmentOriginalsVersion())
			require.NotEqual(t, id.SessionID, s.Identity().SessionID)
			retain(group)
			require.EqualValues(t, 1, s.Status().LastSequence)
		})
	}
}

func fragmentedTCPSpoolBatch(t *testing.T) *data.PacketBatch {
	t.Helper()
	batch := tcpOriginalsSpoolBatch(t)
	packet := batch.Packets[0]
	decoded := gopacket.NewPacket(packet.Data, layers.LinkTypeEthernet, gopacket.Default)
	ip, ok := decoded.NetworkLayer().(*layers.IPv4)
	require.True(t, ok)
	link, ok := decoded.LinkLayer().(*layers.Ethernet)
	require.True(t, ok)
	const split = 64
	var fragments [2][]byte
	for i, payload := range [][]byte{ip.Payload[:split], ip.Payload[split:]} {
		header := *ip
		if i == 0 {
			header.Flags = layers.IPv4MoreFragments
		} else {
			header.FragOffset = split / 8
		}
		buf := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, link, &header, gopacket.Payload(payload)))
		fragments[i] = buf.Bytes()
	}
	value, err := packetwire.OfflineProvenanceFromProto(packet.OfflineProvenance)
	require.NoError(t, err)
	at := value.Packet.OriginalCapture.Timestamp
	context := func(frame []byte, timestamp time.Time) gopacket.CaptureInfo {
		return gopacket.CaptureInfo{Timestamp: timestamp, CaptureLength: len(frame), Length: len(frame)}
	}
	value.Packet.OriginalCapture, value.Packet.EffectiveCapture = context(fragments[0], at), context(packet.Data, at)
	packet.OfflineProvenance, err = packetwire.OfflineProvenanceToProto(value)
	require.NoError(t, err)
	var records []*packetview.OriginalRecord
	for i, frame := range [][]byte{fragments[1], fragments[0]} {
		record, err := packetview.NewOriginalRecord(frame, layers.LinkTypeEthernet, context(frame, at.Add(time.Duration(i-1))), packetview.Recipe{Version: packetview.Version})
		require.NoError(t, err)
		records = append(records, record)
	}
	ordinal := value.Packet.PhysicalOrdinal
	membership := packetview.TCPFragmentCompletion{Ordinal: ordinal, Known: true}
	packet.OfflineTcpOriginals = nil
	packet.OfflineTcpOriginals, err = packetwire.BorrowOfflineTCPOriginalsForVersion(packet, records, []uint64{ordinal - 1, ordinal},
		[]packetview.TCPFragmentCompletion{membership, membership}, packetwire.OfflineTCPFragmentOriginalsVersion)
	require.NoError(t, err)
	return batch
}

func TestPacketSpoolFragmentedTCPProfileIsStickyAcrossReopenAndRotation(t *testing.T) {
	const version = packetwire.OfflineTCPFragmentOriginalsVersion
	cfg := epochConfig(t, true)
	s := createSpool(t, cfg)
	group := fragmentedTCPSpoolBatch(t)
	_, err := s.Enqueue(group)
	require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
	require.Zero(t, s.Status().LastSequence)
	require.NoError(t, s.PrepareOfflineTCPOriginals(version))
	require.NoError(t, s.PrepareOfflineTCPOriginals(version))
	require.EqualValues(t, offlineTCPFragmentCheckpointVersion, s.state.Version)
	legacy := cloneState(s.state)
	legacy.Version = offlineTCPCheckpointVersion
	require.False(t, validCheckpointProfile(legacy))
	_, err = s.Enqueue(tcpOriginalsSpoolBatch(t))
	require.ErrorContains(t, err, "invalid physical TCP SIP originals version")
	require.Zero(t, s.Status().LastSequence)
	retained, err := s.Enqueue(group)
	require.NoError(t, err)
	require.True(t, retained.Stored)
	require.EqualValues(t, 1, retained.Sequence)
	digest, err := packetreceipt.BatchDigest(retained.Batch)
	require.NoError(t, err)

	s = reopenEpochSpool(t, cfg, s)
	require.Equal(t, version, s.OfflineTCPOriginalsVersion())
	require.ErrorIs(t, s.PrepareOfflineTCPOriginals(packetwire.OfflineTCPOriginalsVersion), packetwire.ErrOfflineTCPOriginalsUnsupported)
	batches, err := s.BatchesAfter(0, 1)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	require.True(t, proto.Equal(retained.Batch, batches[0]))
	reopenedDigest, err := packetreceipt.BatchDigest(batches[0])
	require.NoError(t, err)
	require.Equal(t, digest, reopenedDigest)
	require.ErrorIs(t, s.RotateCaptureEpoch(t.Context(), "next-pass"), ErrEpochPending)
	id := s.Identity()
	require.NoError(t, s.SealForRetirement(t.Context(), id, retained.Sequence))
	require.NoError(t, s.PrepareOfflineTCPOriginals(version))
	ack(t, s, retained.Sequence)
	require.NoError(t, s.ConfirmRetirement(id))
	require.NoError(t, s.RotateCaptureEpoch(t.Context(), "next-pass"))
	s = reopenEpochSpool(t, cfg, s)
	require.Equal(t, version, s.OfflineTCPOriginalsVersion())
	require.NotEqual(t, id.SessionID, s.Identity().SessionID)
	retained, err = s.Enqueue(group)
	require.NoError(t, err)
	require.True(t, retained.Stored)
	require.EqualValues(t, 1, retained.Sequence)
}

func TestPacketSpoolOfflineTCPVerifiesBeforeOversizeLoss(t *testing.T) {
	s := createSpool(t, testConfig(t))
	require.NoError(t, s.PrepareOfflineTCPOriginals(packetwire.OfflineTCPOriginalsVersion))
	good := tcpOriginalsSpoolBatch(t)
	s.config.MaxRecordBytes = uint64(proto.Size(good) - 1)
	bad := proto.CloneOf(good)
	bad.Packets[0].OfflineTcpOriginals.Records[0].Data[len(bad.Packets[0].OfflineTcpOriginals.Records[0].Data)-1] ^= 1
	require.NoError(t, s.validateProfileHeaders(bad), "bad TCP payload still has a valid storage shape")
	result, err := s.Enqueue(bad)
	require.Error(t, err)
	require.Equal(t, Result{}, result)
	require.Zero(t, s.Status().LastSequence)
	coverage, err := s.PendingLosses()
	require.NoError(t, err)
	require.Empty(t, coverage.Ranges)
	result, err = s.Enqueue(good)
	require.NoError(t, err)
	require.True(t, result.Committed && result.Dropped)
	require.EqualValues(t, 1, result.Sequence)
	coverage, err = s.PendingLosses()
	require.NoError(t, err)
	require.Equal(t, []LossRange{{First: 1, Last: 1, Reason: "record_too_large"}}, coverage.Ranges)
}

func TestPacketSpoolOfflineTCPRequiresOrdinaryPolicyAndNoSignedPacketProof(t *testing.T) {
	s := createSpool(t, testConfig(t))
	require.NoError(t, s.PrepareOfflineTCPOriginals(packetwire.OfflineTCPOriginalsVersion))
	encode := func(owner string) []byte {
		t.Helper()
		wire, err := proto.Marshal(&management.SignedPolicySnapshot{Snapshot: &management.PolicySnapshot{OwnerKind: owner}})
		require.NoError(t, err)
		return wire
	}
	batch := tcpOriginalsSpoolBatch(t)
	batch.SignedCapturePolicy = encode("li")
	_, err := s.Enqueue(batch)
	require.Error(t, err)
	batch.SignedCapturePolicy = encode("shared")
	batch.Packets[0].CaptureSelectionProof = []byte{1}
	_, err = s.Enqueue(batch)
	require.Error(t, err)
	require.Zero(t, s.Status().LastSequence)
	batch.Packets[0].CaptureSelectionProof = nil
	hiddenProof := protowire.AppendBytes(protowire.AppendTag(nil, 16, protowire.BytesType), []byte{1})
	batch.Packets[0].ProtoReflect().SetUnknown(hiddenProof)
	_, err = s.Enqueue(batch)
	require.Error(t, err)
	require.Zero(t, s.Status().LastSequence)
	batch.Packets[0].ProtoReflect().SetUnknown(nil)
	for _, owner := range []string{"shared", ""} {
		batch.SignedCapturePolicy = encode(owner)
		result, err := s.Enqueue(batch)
		require.NoError(t, err)
		require.Equal(t, batch.SignedCapturePolicy, result.Batch.SignedCapturePolicy)
	}
}
