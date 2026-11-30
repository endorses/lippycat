package packetspool

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func fragmentSpoolBatch(t *testing.T) *data.PacketBatch {
	t.Helper()
	batch := provenanceSpoolBatch(t)
	packet := batch.Packets[0]
	value, err := packetwire.OfflineProvenanceFromProto(packet.OfflineProvenance)
	require.NoError(t, err)
	// This IPv4 UDP datagram has two eight-byte fragments, with the second
	// record arriving later at an earlier observed timestamp.
	segment := []byte{0x13, 0xc4, 0x13, 0xc5, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8}
	binary.BigEndian.PutUint16(segment[4:], uint16(len(segment)))
	ipv4 := func(payload []byte, offset uint16, flags layers.IPv4Flag) []byte {
		t.Helper()
		ip := &layers.IPv4{Version: 4, TTL: 64, Id: 25, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2), Flags: flags, FragOffset: offset}
		buf := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, gopacket.Payload(payload)))
		return buf.Bytes()
	}
	first := ipv4(segment[:8], 0, layers.IPv4MoreFragments)
	last := ipv4(segment[8:], 1, 0)
	logical := ipv4(segment, 0, 0)
	const iface = 3
	at := value.Packet.OriginalCapture.Timestamp
	lastInfo := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(last), Length: len(last) + 10, InterfaceIndex: iface}
	firstInfo := gopacket.CaptureInfo{Timestamp: at.Add(time.Second), CaptureLength: len(first), Length: len(first) + 9, InterfaceIndex: iface}
	value.Packet.OriginalCapture = lastInfo
	value.Packet.EffectiveCapture = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(logical), Length: len(logical), InterfaceIndex: iface}
	value.ObservationTime = firstInfo.Timestamp
	value.Packet.Derived, value.Representation = true, packetwire.OfflineDerivedRepresentative
	packet.OfflineProvenance, err = packetwire.OfflineProvenanceToProto(value)
	require.NoError(t, err)
	packet.Data, packet.CaptureLength, packet.OriginalLength = logical, uint32(len(logical)), uint32(len(logical))
	packet.MatchedFilterIds, packet.DirectMatchedFilterIds = []string{"raw"}, []string{"raw"}
	group, err := packetview.NewFragmentOriginals([]packetview.FragmentRecord{
		{Data: first, Capture: firstInfo, LinkType: layers.LinkTypeRaw, PhysicalOrdinal: value.Packet.PhysicalOrdinal - 1, TimestampKnown: true},
		{Data: last, Capture: lastInfo, LinkType: layers.LinkTypeRaw, PhysicalOrdinal: value.Packet.PhysicalOrdinal, TimestampKnown: true},
	})
	require.NoError(t, err)
	packet.OfflineFragmentOriginals, err = packetwire.BorrowOfflineFragmentOriginals(packet, group, value, nil)
	require.NoError(t, err)
	return batch
}

func TestPacketSpoolFragmentProfilePreservesPendingRecordsAndRotation(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprintf("encrypted=%t", encrypted), func(t *testing.T) {
			cfg := epochConfig(t, encrypted)
			s := createSpool(t, cfg)
			id := s.Identity()
			legacy, err := s.Enqueue(packet("legacy pending"))
			require.NoError(t, err)
			require.NoError(t, s.PrepareOfflineProvenance(packetwire.OfflineProvenanceVersion))
			grouped := fragmentSpoolBatch(t)
			derived := proto.CloneOf(grouped)
			derived.Packets[0].OfflineFragmentOriginals = nil
			olderDerived, err := s.Enqueue(derived)
			require.NoError(t, err)
			before := cloneState(s.state)
			beforeBytes, err := os.ReadFile(filepath.Join(cfg.Directory, recordName(olderDerived.Sequence)))
			require.NoError(t, err)
			refused, err := s.Enqueue(grouped)
			require.ErrorIs(t, err, packetwire.ErrFragmentOriginalsUnsupported)
			require.Equal(t, Result{}, refused)
			require.Equal(t, before, s.state)
			require.NoError(t, s.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
			require.Equal(t, id, s.Identity())
			require.Equal(t, before.Records, s.state.Records)
			require.EqualValues(t, fragmentOriginalsCheckpointVersion, s.state.Version)
			require.ErrorIs(t, s.PrepareFragmentOriginals(0), packetwire.ErrFragmentOriginalsUnsupported)
			require.ErrorIs(t, s.PrepareOfflineProvenance(0), packetwire.ErrOfflineProvenanceUnsupported)
			stored, err := s.Enqueue(grouped)
			require.NoError(t, err)
			require.True(t, stored.Stored)
			require.EqualValues(t, 3, stored.Sequence)
			afterBytes, err := os.ReadFile(filepath.Join(cfg.Directory, recordName(olderDerived.Sequence)))
			require.NoError(t, err)
			require.Equal(t, beforeBytes, afterBytes)

			require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
			blocked := s.Status().DestinationAccess
			require.NoError(t, s.SealForRetirement(t.Context(), id, stored.Sequence))
			s = reopenEpochSpool(t, cfg, s)
			require.Equal(t, blocked, s.Status().DestinationAccess)
			require.EqualValues(t, packetwire.FragmentOriginalsVersion, s.FragmentOriginalsVersion())
			require.EqualValues(t, packetwire.OfflineProvenanceVersion, s.OfflineProvenanceVersion())
			require.EqualValues(t, fragmentOriginalsCheckpointVersion, s.state.Version)
			require.True(t, s.Status().RetirementRequested)
			require.ErrorIs(t, s.AuthorizePayload(accessIdentity(id)), ErrDestinationBlocked)
			require.NoError(t, s.EnableDestinationAfterAuthentication(id, blocked))
			recovered, err := s.BatchesAfter(0, 3)
			require.NoError(t, err)
			require.Len(t, recovered, 3)
			for i, old := range []*data.PacketBatch{legacy.Batch, olderDerived.Batch, stored.Batch} {
				require.True(t, proto.Equal(old, recovered[i]))
				beforeDigest, err := packetreceipt.BatchDigest(old)
				require.NoError(t, err)
				afterDigest, err := packetreceipt.BatchDigest(recovered[i])
				require.NoError(t, err)
				require.Equal(t, beforeDigest, afterDigest)
			}
			ack(t, s, stored.Sequence)
			require.ErrorIs(t, s.RotateCaptureEpoch(t.Context(), "next-pass"), ErrRetirementPending)
			require.NoError(t, s.ConfirmRetirement(id))
			require.NoError(t, s.RotateCaptureEpoch(t.Context(), "next-pass"))
			newID := s.Identity()
			require.NotEqual(t, id.SessionID, newID.SessionID)
			s = reopenEpochSpool(t, cfg, s)
			require.Equal(t, newID, s.Identity())
			require.False(t, s.Status().RetirementRequested)
			require.EqualValues(t, fragmentOriginalsCheckpointVersion, s.state.Version)
			require.EqualValues(t, packetwire.FragmentOriginalsVersion, s.FragmentOriginalsVersion())
			fresh, err := s.Enqueue(grouped)
			require.NoError(t, err)
			require.EqualValues(t, 1, fresh.Sequence)
			require.ErrorIs(t, s.Ack(id.SourceID, id.SessionID, id.DestinationID, id.AckScope, fresh.Sequence), ErrIdentity)
		})
	}
}

func TestPacketSpoolFragmentPreparationCommitsBothProfiles(t *testing.T) {
	cfg := testConfig(t)
	s := createSpool(t, cfg)
	require.NoError(t, s.PrepareFragmentOriginals(0))
	require.ErrorIs(t, s.PrepareFragmentOriginals(2), packetwire.ErrFragmentOriginalsUnsupported)
	injected := errors.New("unconfirmed fragment profile publication")
	replace := s.fs.replace
	s.fs.replace = func(name string, raw []byte) (securestore.Outcome, error) {
		require.Equal(t, stateName, name)
		return securestore.Uncertain, injected
	}
	err := s.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion)
	require.ErrorIs(t, err, injected)
	require.Equal(t, securestore.Uncertain, securestore.OutcomeOf(err))
	require.Zero(t, s.FragmentOriginalsVersion())
	require.Zero(t, s.OfflineProvenanceVersion())
	_, err = s.Enqueue(fragmentSpoolBatch(t))
	require.ErrorIs(t, err, ErrUncertain)
	s.fs.replace = replace
	s = reopenEpochSpool(t, cfg, s)
	require.Zero(t, s.FragmentOriginalsVersion())
	require.Zero(t, s.OfflineProvenanceVersion())
	require.NoError(t, s.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
	s.fs.replace = func(string, []byte) (securestore.Outcome, error) {
		t.Fatal("idempotent fragment profile preparation tried to publish a checkpoint")
		return securestore.NotCommitted, nil
	}
	require.NoError(t, s.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
	require.NoError(t, s.PrepareOfflineProvenance(packetwire.OfflineProvenanceVersion))
	raw, err := s.read(stateName, maxManifest)
	require.NoError(t, err)
	var checkpoint state
	require.NoError(t, json.Unmarshal(raw, &checkpoint))
	require.EqualValues(t, fragmentOriginalsCheckpointVersion, checkpoint.Version)
	require.EqualValues(t, packetwire.FragmentOriginalsVersion, checkpoint.FragmentOriginalsVersion)
	require.EqualValues(t, packetwire.OfflineProvenanceVersion, checkpoint.OfflineProvenanceVersion)
	// Older checkpoints cannot claim the new fragment capability even when
	// every identity and retention field is otherwise valid.
	old := checkpoint
	old.Version = retirementCheckpointVersion
	require.ErrorIs(t, s.validateState(old), ErrIdentity)
	checkpoint.OfflineProvenanceVersion = 0
	require.ErrorIs(t, s.validateState(checkpoint), ErrIdentity)
}

func TestPacketSpoolFragmentRejectsNestedUnknownBeforePublication(t *testing.T) {
	cfg := testConfig(t)
	s := createSpool(t, cfg)
	require.NoError(t, s.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
	stored, err := s.Enqueue(fragmentSpoolBatch(t))
	require.NoError(t, err)
	before := cloneState(s.state)
	malformed := fragmentSpoolBatch(t)
	facts := malformed.Packets[0].OfflineFragmentOriginals.Records[0].Capture
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1)
	facts.ProtoReflect().SetUnknown(unknown)
	result, err := s.Enqueue(malformed)
	require.Error(t, err)
	require.Equal(t, Result{}, result)
	require.Equal(t, before, s.state)
	s = reopenEpochSpool(t, cfg, s)
	recovered, err := s.BatchesAfter(0, 2)
	require.NoError(t, err)
	require.Len(t, recovered, 1)
	require.True(t, proto.Equal(stored.Batch, recovered[0]))
}
