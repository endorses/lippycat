package dns

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestMetadataFromDecodedMultipleQuestionsAndDistinctTargets(t *testing.T) {
	source := &layers.DNS{ID: 9, QR: true, Z: 3,
		Questions: []layers.DNSQuestion{{Name: []byte("first.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}, {Name: []byte("second.test"), Type: layers.DNSTypeAAAA, Class: layers.DNSClassIN}},
		Answers: []layers.DNSResourceRecord{
			{Name: []byte("first.test"), Type: layers.DNSTypeNS, Class: layers.DNSClassIN, NS: []byte("ns.test")},
			{Name: []byte("first.test"), Type: layers.DNSTypePTR, Class: layers.DNSClassIN, PTR: []byte("ptr.test")},
			{Name: []byte("first.test"), Type: layers.DNSTypeCNAME, Class: layers.DNSClassIN, CNAME: []byte("alias.test")},
		}}
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, source))
	require.True(t, ValidateWire(buf.Bytes()))
	packet := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeDNS, gopacket.NoCopy)
	require.Nil(t, packet.ErrorLayer())
	wire := packet.Layer(layers.LayerTypeDNS).(*layers.DNS)
	got := MetadataFromDecoded(wire)
	require.Equal(t, "first.test", got.QueryName)
	require.EqualValues(t, 2, got.QuestionCount)
	require.True(t, got.AuthenticatedData)
	require.True(t, got.CheckingDisabled)
	require.Len(t, got.Answers, 3)
	require.Equal(t, "ns.test", got.Answers[0].Data)
	require.Equal(t, "ptr.test", got.Answers[1].Data)
	require.Equal(t, "alias.test", got.Answers[2].Data)
	require.Equal(t, got, NewParser().Parse(packet))
}

func TestMetadataFromDecodedCanonicalPresentationAndOwnedText(t *testing.T) {
	require.Nil(t, MetadataFromDecoded(nil))
	wire := &layers.DNS{Questions: []layers.DNSQuestion{{Name: []byte{0xff}, Type: layers.DNSTypeA}}, Answers: []layers.DNSResourceRecord{
		{Name: []byte("txt.test"), Type: layers.DNSTypeTXT, Data: []byte{3, 'a', 'b', 'c'}},
		{Name: []byte("soa.test"), Type: layers.DNSTypeSOA, Data: make([]byte, 22)},
		{Name: []byte("mx.test"), Type: layers.DNSTypeMX, MX: layers.DNSMX{Preference: 10, Name: []byte("mail.test")}},
	}}
	got := MetadataFromDecoded(wire)
	require.Equal(t, "�", got.QueryName)
	require.Equal(t, "\x03abc", got.Answers[0].Data)
	require.Equal(t, "<SOA 22 bytes>", got.Answers[1].Data)
	require.Equal(t, "10 mail.test", got.Answers[2].Data)
	wire.Answers[0].Name[0] = 'X'
	wire.Answers[0].Data[1] = 'X'
	wire.Answers[2].MX.Name[0] = 'X'
	require.Equal(t, "txt.test", got.Answers[0].Name)
	require.Equal(t, "\x03abc", got.Answers[0].Data)
	require.Equal(t, "10 mail.test", got.Answers[2].Data)
}
