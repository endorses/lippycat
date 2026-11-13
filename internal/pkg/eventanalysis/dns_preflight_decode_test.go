package eventanalysis

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func dnsPreflightRaw(t *testing.T, payload []byte) *data.CapturedPacket {
	t.Helper()
	packet, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.53", 41000, 53, payload, time.Unix(8000, 0))
	require.NoError(t, err)
	return &data.CapturedPacket{Data: packet.Packet.Data(), LinkType: uint32(layers.LinkTypeEthernet), TimestampNs: time.Unix(8000, 0).UnixNano(), CaptureLength: uint32(len(packet.Packet.Data())), OriginalLength: uint32(len(packet.Packet.Data())), Metadata: &data.PacketMetadata{SrcIp: "192.0.2.1", DstIp: "192.0.2.53", SrcPort: 41000, DstPort: 53, Transport: "udp", Protocol: "DNS"}}
}

func TestDNSPreflightStandardPortAccessorsCannotForceApplicationDecode(t *testing.T) {
	payload := canonicalDNSPayload(t, 7, "query.test", false)
	raw := dnsPreflightRaw(t, payload)
	standard := gopacket.NewPacket(raw.Data, layers.LinkTypeEthernet, gopacket.NoCopy)
	require.NotNil(t, standard.Layer(layers.LayerTypeDNS), "fixture exercises auto DNS dispatch")
	packet := gopacket.NewPacket(raw.Data, transportOnlyDecoder{layers.LinkTypeEthernet}, gopacket.NoCopy)
	require.Nil(t, packet.ErrorLayer())
	require.NotEmpty(t, packet.Layers())
	require.Nil(t, packet.ApplicationLayer())
	require.Nil(t, packet.Layer(layers.LayerTypeDNS))
	require.Equal(t, payload, packet.TransportLayer().LayerPayload())
	require.Nil(t, packet.Layer(layers.LayerTypeDNS), "all eager accessors remain transport-only")
	reservation, err := DNSDecodingReservation(payload)
	require.NoError(t, err)
	calls := 0
	r, _, _ := dnsRetentionRuntime(t, reservation-1, true, DNSMessageSelectorFunc(func(DNSMessageSelectionInput) bool { calls++; return true }))
	r.cfg.Policy.DNS.Ports = []uint16{53}
	require.NoError(t, r.ObserveCaptured(Source{NodeID: "edge"}, []*data.CapturedPacket{raw}))
	require.Zero(t, calls)
	require.Positive(t, r.DNSRetentionStats().DecodeRejected)
	require.Zero(t, r.DNSRetentionStats().Used)
	require.Zero(t, r.DNSRetentionStats().Peak)
}

func TestDNSPreflightIgnoresSuppliedApplicationAllocationTrees(t *testing.T) {
	payload := canonicalDNSPayload(t, 7, "query.test", false)
	raw := dnsPreflightRaw(t, payload)
	reservation, err := DNSDecodingReservation(payload)
	require.NoError(t, err)
	r, _, _ := dnsRetentionRuntime(t, reservation-1, true, DNSMessageSelectorFunc(func(DNSMessageSelectionInput) bool { return false }))
	r.cfg.Policy.DNS.Ports = []uint16{53}
	r.dnsQueries = nil // Isolate the projection from independent query-tracker custody.
	source := Source{NodeID: "edge"}
	observe := func() {
		if err := r.ObserveCaptured(source, []*data.CapturedPacket{raw}); err != nil {
			panic(err)
		}
	}
	small := testing.AllocsPerRun(20, observe)
	supplied := &data.DNSMetadata{Answers: make([]*data.DNSAnswer, 4096)}
	for i := range supplied.Answers {
		supplied.Answers[i] = &data.DNSAnswer{Name: "untrusted.test", Data: "discarded"}
	}
	raw.Metadata.Dns = supplied
	raw.Metadata.Http = &data.HTTPMetadata{Headers: map[string]string{"untrusted": "discarded"}}
	raw.Metadata.Email = &data.EmailMetadata{RcptTo: make([]string, 4096)}
	raw.Metadata.Details = map[string]string{"untrusted": "discarded"}
	large := testing.AllocsPerRun(20, observe)
	require.Equal(t, small, large, "discarded transported application trees must not add runtime clone allocations")
	require.Same(t, supplied, raw.Metadata.Dns)
	require.Len(t, supplied.Answers, 4096)
	require.Zero(t, r.DNSRetentionStats().Used)
	view := flowOnlyMetadata(raw.Metadata)
	require.Nil(t, view.Dns)
	require.Nil(t, view.Http)
	require.Nil(t, view.Email)
	require.Nil(t, view.Details)
	require.Equal(t, raw.Metadata.SrcIp, view.SrcIp)
}

// Counting only the caller's first decoder proves that none of its lazy layer
// accessors ran; inspecting caller.Layer(DNS) would itself destroy that proof.
type dnsCountingLocalDecoder struct{ calls *int }

func (d dnsCountingLocalDecoder) Decode(bytes []byte, p gopacket.PacketBuilder) error {
	*d.calls++
	return layers.LinkTypeEthernet.Decode(bytes, p)
}

func TestDNSPreflightLocalLazyPacketRemainsUndecoded(t *testing.T) {
	payload := canonicalDNSPayload(t, 7, "query.test", false)
	raw := dnsPreflightRaw(t, payload)
	reservation, err := DNSDecodingReservation(payload)
	require.NoError(t, err)
	for _, refuse := range []bool{true, false} {
		t.Run(map[bool]string{true: "refused", false: "admitted"}[refuse], func(t *testing.T) {
			limit := reservation
			if refuse {
				limit--
			}
			r, d, s := dnsRetentionRuntime(t, limit, true, DNSMessageSelectorFunc(func(DNSMessageSelectionInput) bool { return true }))
			r.cfg.Policy.DNS.Ports = []uint16{53}
			calls := 0
			original := gopacket.NewPacket(raw.Data, dnsCountingLocalDecoder{&calls}, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
			ci := gopacket.CaptureInfo{Timestamp: time.Unix(8000, 0), CaptureLength: len(raw.Data), Length: len(raw.Data), InterfaceIndex: 7, AncillaryData: []any{"capture-mark"}}
			original.Metadata().CaptureInfo = ci
			info := capture.PacketInfo{Packet: original, LinkType: layers.LinkTypeEthernet, Interface: "local7", SourcePath: "capture.pcap", SourceInterfaceID: 9}
			require.NoError(t, r.ObservePacket(Source{NodeID: "edge", CaptureSource: "local"}, info))
			require.Zero(t, calls, "local caller decoder must remain untouched, including enrichment/ICMP layer scans")
			require.Equal(t, ci, original.Metadata().CaptureInfo)
			require.Zero(t, r.DNSRetentionStats().Used)
			got, _ := dnsReassemblyOutput(t, d, s)
			if refuse {
				require.Empty(t, got)
				require.Positive(t, r.DNSRetentionStats().DecodeRejected)
				require.Zero(t, r.DNSRetentionStats().Peak)
			} else {
				require.Len(t, got, 1)
				env := got[0].Envelope()
				require.Equal(t, ci.Timestamp, env.Timestamp)
				require.Equal(t, "local7", env.Provenance.InterfaceName)
				require.EqualValues(t, 9, env.Provenance.InterfaceIndex)
				require.Equal(t, "capture.pcap", env.Provenance.InputFile)
			}
		})
	}
}

func TestDNSPreflightLocalDedicatedProfileSkipsDiscardedRADIUSConversion(t *testing.T) {
	raw := dnsPreflightRaw(t, canonicalDNSPayload(t, 7, "query.test", false))
	reservation, err := DNSDecodingReservation(canonicalDNSPayload(t, 7, "query.test", false))
	require.NoError(t, err)
	r, _, _ := dnsRetentionRuntime(t, reservation-1, true, nil)
	r.cfg.Policy.DNS.Ports = []uint16{53}
	r.dnsQueries = nil
	calls := 0
	original := gopacket.NewPacket(raw.Data, dnsCountingLocalDecoder{&calls}, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	original.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(8000, 0), CaptureLength: len(raw.Data), Length: len(raw.Data)}
	info := capture.PacketInfo{Packet: original, LinkType: layers.LinkTypeEthernet, Interface: "local0"}
	observe := func() {
		if err := r.ObservePacket(Source{NodeID: "edge"}, info); err != nil {
			panic(err)
		}
	}
	baseline := testing.AllocsPerRun(20, observe)
	info.RADIUS = &radius.Observation{Message: &radius.Message{Attributes: make([]radius.Attribute, 4096)}}
	for i := range info.RADIUS.Message.Attributes {
		info.RADIUS.Message.Attributes[i].Value = []byte("discarded")
	}
	withRADIUS := testing.AllocsPerRun(20, observe)
	require.Equal(t, baseline, withRADIUS, "dedicated DNS must not convert discarded RADIUS attributes")
	require.Zero(t, calls)
	require.Zero(t, r.DNSRetentionStats().Used)
}

func TestDNSPreflightLocalPreservesDetectedTransportTruncation(t *testing.T) {
	raw := dnsPreflightRaw(t, canonicalDNSPayload(t, 7, "query.test", false))
	// UDP advertises one missing byte, while its physically present payload is a
	// complete DNS message and the supplied capture lengths claim completeness.
	// Trusting only the caller's false Truncated bit would wrongly publish DNS.
	udpLength := binary.BigEndian.Uint16(raw.Data[38:40])
	binary.BigEndian.PutUint16(raw.Data[38:40], udpLength+1)
	detected := gopacket.NewPacket(raw.Data, transportOnlyDecoder{layers.LinkTypeEthernet}, gopacket.NoCopy)
	require.True(t, detected.Metadata().Truncated)
	calls := 0
	original := gopacket.NewPacket(raw.Data, dnsCountingLocalDecoder{&calls}, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	original.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(8000, 0), CaptureLength: len(raw.Data), Length: len(raw.Data)}
	selected := 0
	r, d, s := dnsRetentionRuntime(t, dnsRetentionLimit(t), true, DNSMessageSelectorFunc(func(DNSMessageSelectionInput) bool { selected++; return true }))
	r.cfg.Policy.DNS.Ports = []uint16{53}
	require.NoError(t, r.ObservePacket(Source{NodeID: "edge"}, capture.PacketInfo{Packet: original, LinkType: layers.LinkTypeEthernet, Interface: "local0"}))
	require.Zero(t, calls)
	require.False(t, original.Metadata().Truncated, "caller metadata is never mutated")
	require.Zero(t, selected)
	got, _ := dnsReassemblyOutput(t, d, s)
	require.Empty(t, got)
	require.Zero(t, r.DNSRetentionStats().Peak)
}
