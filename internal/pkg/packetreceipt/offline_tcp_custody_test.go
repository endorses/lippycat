package packetreceipt

import (
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func offlineTCPCustodyMessage(t *testing.T, sequence uint64) *data.ReliablePacketMessage {
	t.Helper()
	const sip = "INVITE sip:processor@example.test SIP/2.0\r\nCall-ID: tcp-custody\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
	const link = uint32(layers.LinkTypeEthernet)
	frame := func(payload string, seq uint32, sourceByte byte) []byte {
		t.Helper()
		ether := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, sourceByte}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
		tcp := &layers.TCP{SrcPort: 60001, DstPort: 5060, Seq: seq, ACK: true}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
		buf := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ether, ip, tcp, gopacket.Payload(payload)))
		return buf.Bytes()
	}
	at := time.Unix(1_700_000_000, 28).UTC()
	facts := func(raw []byte, at time.Time) *data.OfflineCaptureInfo {
		return &data.OfflineCaptureInfo{Timestamp: &data.OfflineCaptureTime{Seconds: at.Unix(), Nanoseconds: uint32(at.Nanosecond())}, CaptureLength: uint32(len(raw)), OriginalLength: uint32(len(raw))}
	}
	const split = 33
	head := frame(sip[:split], 100, 1)
	tail := frame(sip[split:], 100+split, 1)
	logical := frame(sip, 1, 0)
	message := custodyTestMessage(sequence)
	message.Batch.Packets[0] = &data.CapturedPacket{
		Data: logical, LinkType: link, TimestampNs: at.UnixNano(), CaptureLength: uint32(len(logical)), OriginalLength: uint32(len(logical)),
		Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "tcp-custody", Method: "INVITE", CseqMethod: "INVITE", CseqNumber: 1}},
		OfflineProvenance: &data.OfflinePacketProvenance{
			Version: packetwire.OfflineProvenanceVersion, InputFile: "test.pcap", PhysicalOrdinal: 5, CaptureEpoch: "native-file", Derived: true, Representation: uint32(packetwire.OfflineDerivedRepresentative),
			Context:         &data.OfflineCaptureContext{Format: uint32(offline.CaptureFormatPCAP), ByteOrder: uint32(offline.CaptureLittleEndian), LinkType: link, Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9},
			OriginalCapture: facts(tail, at), EffectiveCapture: facts(logical, at), OriginalLinkType: link, EffectiveLinkType: link,
		},
		OfflineTcpOriginals: &data.OfflineTCPOriginals{Version: packetwire.OfflineTCPOriginalsVersion, Records: []*data.OfflineTCPRecord{
			{Data: tail, Capture: facts(tail, at), PhysicalOrdinal: 5},
			{Data: head, Capture: facts(head, at.Add(time.Nanosecond)), PhysicalOrdinal: 7},
		}},
	}
	return message
}

func TestCustodyOfflineTCPOriginalsKeepsExistingProfilesAndDigest(t *testing.T) {
	for name, configuration := range map[string]func(*testing.T) StoreConfig{"private": custodyTestConfig, "encrypted": encryptedCustodyConfig} {
		t.Run(name, func(t *testing.T) {
			config := configuration(t)
			require.NoError(t, Initialize(config))
			store, err := Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			signer, verifier := receiptAuthority(t, "tcp-custody-authority")
			accept := func(message *data.ReliablePacketMessage) *data.RawPacketReceipt {
				t.Helper()
				receipt, duplicate, err := store.Accept(message)
				require.NoError(t, err)
				require.False(t, duplicate)
				require.NoError(t, signer.Sign(receipt))
				return receipt
			}
			legacy := custodyTestMessage(1)
			legacyReceipt := accept(legacy)
			require.NoError(t, store.PrepareOfflineTCPOriginals(0))
			require.ErrorIs(t, store.PrepareOfflineTCPOriginals(packetwire.OfflineTCPFragmentOriginalsVersion+1), packetwire.ErrOfflineTCPOriginalsUnsupported)
			require.Zero(t, store.OfflineTCPOriginalsVersion())
			require.NoError(t, store.PrepareOfflineProvenance(packetwire.OfflineProvenanceVersion))
			grouped := offlineTCPCustodyMessage(t, 2)
			receipt, duplicate, err := store.Accept(grouped)
			require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
			require.Nil(t, receipt)
			require.False(t, duplicate)

			require.NoError(t, store.PrepareOfflineTCPOriginals(packetwire.OfflineTCPOriginalsVersion))
			require.NoError(t, store.PrepareOfflineTCPOriginals(packetwire.OfflineTCPOriginalsVersion))
			require.ErrorIs(t, store.PrepareOfflineTCPOriginals(0), packetwire.ErrOfflineTCPOriginalsUnsupported)
			require.NoError(t, store.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
			require.NoError(t, store.PrepareLiveFragmentOriginals(packetwire.LiveFragmentOriginalsVersion))
			require.Equal(t, offlineTCPCustodyFormat, store.state.Version)

			malformed := proto.CloneOf(grouped)
			record := malformed.Batch.Packets[0].OfflineTcpOriginals.Records[1]
			record.Data[len(record.Data)-1] ^= 1
			before, err := store.read(custodyName, config.MaxBytes)
			require.NoError(t, err)
			receipt, duplicate, err = store.Accept(malformed)
			require.ErrorContains(t, err, "exact selected SIP message")
			require.Nil(t, receipt)
			require.False(t, duplicate)
			after, err := store.read(custodyName, config.MaxBytes)
			require.NoError(t, err)
			require.Equal(t, before, after, "a malformed group must not commit an acceptance or receipt")

			wholeReceipt := accept(grouped)
			at := time.Date(2500, 1, 2, 3, 4, 5, 987, time.UTC)
			fragment := custodyFragmentMessage(t, at, 3)
			fragmentReceipt := accept(fragment)
			live := liveFragmentCustodyMessage(t, at, 4)
			liveReceipt := accept(live)
			require.NoError(t, store.Close())
			store, err = Open(config)
			require.NoError(t, err)
			require.Equal(t, packetwire.OfflineTCPOriginalsVersion, store.OfflineTCPOriginalsVersion())
			require.Equal(t, packetwire.OfflineProvenanceVersion, store.OfflineProvenanceVersion())
			require.Equal(t, packetwire.FragmentOriginalsVersion, store.FragmentOriginalsVersion())
			require.Equal(t, packetwire.LiveFragmentOriginalsVersion, store.LiveFragmentOriginalsVersion())
			pending, err := store.Pending(8)
			require.NoError(t, err)
			require.Len(t, pending, 4)
			for i, fixture := range []struct {
				message *data.ReliablePacketMessage
				receipt *data.RawPacketReceipt
			}{{legacy, legacyReceipt}, {grouped, wholeReceipt}, {fragment, fragmentReceipt}, {live, liveReceipt}} {
				require.True(t, proto.Equal(fixture.message.Batch, pending[i].Batch))
				require.NoError(t, verifier.Verify(fixture.receipt, fixture.message.Identity, pending[i].Batch))
				same, duplicate, err := store.Accept(fixture.message)
				require.NoError(t, err)
				require.True(t, duplicate)
				require.Equal(t, fixture.receipt.ContentSha256, same.ContentSha256)
				require.NoError(t, store.Processed(fixture.message.Identity, fixture.message.Batch.Sequence, same.ContentSha256))
			}
			mutated := proto.CloneOf(grouped)
			mutated.Batch.Packets[0].OfflineTcpOriginals.Records[1].Data[0] ^= 1
			_, _, err = store.Accept(mutated)
			require.ErrorContains(t, err, "conflicting raw packet identity reuse")
		})
	}
}

func offlineFragmentedTCPCustodyMessage(t *testing.T, sequence uint64) *data.ReliablePacketMessage {
	t.Helper()
	message := offlineTCPCustodyMessage(t, sequence)
	packet := message.Batch.Packets[0]
	fragments := ipv4TCPCustodyFragments(t, packet.Data, 64)
	group, provenance := packet.OfflineTcpOriginals, packet.OfflineProvenance
	group.Version = packetwire.OfflineTCPFragmentOriginalsVersion
	ordinal := group.Records[1].PhysicalOrdinal
	for i, frame := range [][]byte{fragments[1], fragments[0]} {
		record := group.Records[i]
		record.Data = frame
		record.Capture.CaptureLength, record.Capture.OriginalLength = uint32(len(frame)), uint32(len(frame))
		record.FragmentCompletionOrdinal = proto.Uint64(ordinal)
	}
	completion := group.Records[1].Capture
	packet.TimestampNs = time.Unix(completion.Timestamp.Seconds, int64(completion.Timestamp.Nanoseconds)).UnixNano()
	provenance.PhysicalOrdinal = ordinal
	provenance.OriginalCapture = proto.CloneOf(completion)
	provenance.EffectiveCapture = &data.OfflineCaptureInfo{Timestamp: proto.CloneOf(completion.Timestamp), CaptureLength: packet.CaptureLength, OriginalLength: packet.OriginalLength}
	return message
}

func ipv4TCPCustodyFragments(t *testing.T, frame []byte, split int) [2][]byte {
	t.Helper()
	decoded := gopacket.NewPacket(frame, layers.LinkTypeEthernet, gopacket.Default)
	ip, ok := decoded.NetworkLayer().(*layers.IPv4)
	require.True(t, ok)
	link, ok := decoded.LinkLayer().(*layers.Ethernet)
	require.True(t, ok)
	var fragments [2][]byte
	for i, payload := range [][]byte{ip.Payload[:split], ip.Payload[split:]} {
		header := *ip
		if i == 0 {
			header.Flags = layers.IPv4MoreFragments
		} else {
			header.FragOffset = uint16(split / 8)
		}
		buf := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, link, &header, gopacket.Payload(payload)))
		fragments[i] = buf.Bytes()
	}
	return fragments
}

func TestCustodyFragmentedTCPPreparationPreservesLegacyPendingReceipts(t *testing.T) {
	const v2 = packetwire.OfflineTCPFragmentOriginalsVersion
	config := encryptedCustodyConfig(t)
	require.NoError(t, Initialize(config))
	store, err := Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	require.NoError(t, store.PrepareOfflineTCPOriginals(packetwire.OfflineTCPOriginalsVersion))
	v1, fragmented := offlineTCPCustodyMessage(t, 1), offlineFragmentedTCPCustodyMessage(t, 1)
	fragmented.Identity.ProducerSessionId = "fragmented-tcp-session"
	fragmented.Batch.ProducerSessionId = fragmented.Identity.ProducerSessionId
	v1receipt, duplicate, err := store.Accept(v1)
	require.NoError(t, err)
	require.False(t, duplicate)
	before := store.clone()
	_, _, err = store.Accept(fragmented)
	require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
	require.Equal(t, before, store.state)
	signer, verifier := receiptAuthority(t, "fragmented-tcp-custody-authority")
	require.NoError(t, signer.Sign(v1receipt))

	require.NoError(t, store.PrepareOfflineTCPOriginals(v2))
	require.NoError(t, store.PrepareOfflineTCPOriginals(packetwire.OfflineTCPOriginalsVersion))
	require.Equal(t, v2, store.OfflineTCPOriginalsVersion())
	require.Equal(t, offlineTCPFragmentCustodyFormat, store.state.Version)
	require.Equal(t, before.Sessions, store.state.Sessions)
	require.False(t, validCustodyFormat(offlineTCPCustodyFormat, 1, 0, 0, v2, 0))
	malformed := proto.CloneOf(fragmented)
	malformed.Batch.Packets = append(malformed.Batch.Packets, v1.Batch.Packets[0])
	_, _, err = store.Accept(malformed)
	require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
	require.Equal(t, before.Sessions, store.state.Sessions)
	fragmentReceipt, duplicate, err := store.Accept(fragmented)
	require.NoError(t, err)
	require.False(t, duplicate)
	require.NoError(t, signer.Sign(fragmentReceipt))

	require.NoError(t, store.Close())
	store, err = Open(config)
	require.NoError(t, err)
	require.Equal(t, v2, store.OfflineTCPOriginalsVersion())
	pending, err := store.Pending(2)
	require.NoError(t, err)
	require.Len(t, pending, 2)
	bySession := make(map[string]*data.PacketBatch, len(pending))
	for _, item := range pending {
		bySession[item.Identity.ProducerSessionId] = item.Batch
	}
	for _, item := range []struct {
		message *data.ReliablePacketMessage
		receipt *data.RawPacketReceipt
	}{{v1, v1receipt}, {fragmented, fragmentReceipt}} {
		batch := bySession[item.message.Identity.ProducerSessionId]
		require.True(t, proto.Equal(item.message.Batch, batch))
		require.NoError(t, verifier.Verify(item.receipt, item.message.Identity, batch))
		replayed, duplicate, err := store.Accept(item.message)
		require.NoError(t, err)
		require.True(t, duplicate)
		require.Equal(t, item.receipt.ContentSha256, replayed.ContentSha256)
	}
	v1next := offlineTCPCustodyMessage(t, 2)
	_, duplicate, err = store.Accept(v1next)
	require.NoError(t, err)
	require.False(t, duplicate)
}

func TestCustodyOfflineTCPOriginalsCapabilityIsOpenOnly(t *testing.T) {
	config := custodyTestConfig(t)
	require.NoError(t, Initialize(config))
	store, err := Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	for _, message := range []*data.ReliablePacketMessage{offlineTCPCustodyMessage(t, 1), retirementRequest(custodyTestMessage(1).Identity)} {
		message.OfflineTcpOriginalsVersion = packetwire.OfflineTCPOriginalsVersion
		require.ErrorContains(t, ValidateIngressShape(message), "open-only")
		receipt, duplicate, err := store.Accept(message)
		require.ErrorContains(t, err, "open-only")
		require.Nil(t, receipt)
		require.False(t, duplicate)
	}
	require.Zero(t, store.Stats().Sessions)
}

func TestCustodyUnpreparedOfflineTCPWireRefusesOpaqueSubtree(t *testing.T) {
	for _, kind := range []protowire.Type{protowire.BytesType, protowire.VarintType, protowire.StartGroupType} {
		packet := protowire.AppendTag(nil, packetwire.OfflineTCPOriginalsFieldNumber, kind)
		batch := protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), packet)
		require.ErrorIs(t, validateBatchWireProfile(batch, len(batch), 1, 1, 1), packetwire.ErrOfflineTCPOriginalsUnsupported)
	}
}
