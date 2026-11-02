package eventanalysis

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestDNSCanonicalDecodedProjectionFollowsAllQuestions(t *testing.T) {
	wire := &layers.DNS{ID: 7, QR: true, Z: 3,
		Questions: []layers.DNSQuestion{{Name: []byte("first.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}, {Name: []byte("second.test"), Type: layers.DNSTypeAAAA, Class: layers.DNSClassIN}},
		Answers: []layers.DNSResourceRecord{
			{Name: []byte("first.test"), Type: layers.DNSTypeCNAME, Class: layers.DNSClassIN, TTL: 1, CNAME: []byte("alias.test")},
			{Name: []byte("second.test"), Type: layers.DNSTypeNS, Class: layers.DNSClassIN, TTL: 2, NS: []byte("ns.test")},
			{Name: []byte("second.test"), Type: layers.DNSTypePTR, Class: layers.DNSClassIN, TTL: 3, PTR: []byte("ptr.test")},
		},
	}
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, wire))
	selected := false
	r, d, s := dnsRetentionRuntime(t, 64<<20, true, DNSMessageSelectorFunc(func(input DNSMessageSelectionInput) bool {
		selected = true
		require.True(t, input.Metadata.AuthenticatedData)
		require.True(t, input.Metadata.CheckingDisabled)
		require.Equal(t, []string{"first.test", "second.test", "first.test", "alias.test", "second.test", "second.test"}, input.Domains)
		return true
	}))
	packet, err := eventfixture.NetworkDatagram("192.0.2.53", "192.0.2.1", 18053, 41000, buf.Bytes(), time.Unix(100, 0))
	require.NoError(t, err)
	require.NoError(t, r.ObservePacket(Source{NodeID: "edge"}, packet))
	got, _ := dnsReassemblyOutput(t, d, s)
	require.True(t, selected)
	require.Len(t, got, 1)
	require.Equal(t, "first.test", got[0].Query)
	require.Equal(t, []string{"alias.test", "ns.test", "ptr.test"}, got[0].Answers)
	require.Equal(t, []time.Duration{time.Second, 2 * time.Second, 3 * time.Second}, got[0].TTLs)
	require.Zero(t, r.DNSRetentionStats().Used)
}
